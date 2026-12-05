"""Per-engagement token-bucket rate limiting."""

from __future__ import annotations

import asyncio
import time


class TokenBucket:
    def __init__(self, rate: float, capacity: float | None = None) -> None:
        self.rate = max(0.001, rate)
        self.capacity = max(1.0, capacity if capacity is not None else self.rate)
        self.tokens = self.capacity
        self.updated = time.monotonic()
        self._lock = asyncio.Lock()

    async def acquire(self, tokens: float = 1.0, *, timeout: float = 120.0) -> None:
        deadline = time.monotonic() + timeout
        async with self._lock:
            while True:
                now = time.monotonic()
                elapsed = now - self.updated
                self.tokens = min(self.capacity, self.tokens + elapsed * self.rate)
                self.updated = now
                if self.tokens >= tokens:
                    self.tokens -= tokens
                    return
                needed = (tokens - self.tokens) / self.rate
                if now + needed > deadline:
                    raise TimeoutError("rate limiter wait exceeded timeout")
                await asyncio.sleep(min(needed, 5.0))


class RateLimiterRegistry:
    def __init__(self) -> None:
        self._buckets: dict[str, TokenBucket] = {}
        self._lock = asyncio.Lock()

    async def acquire(self, key: str, rate: float) -> None:
        safe_rate = max(0.001, float(rate))
        async with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                bucket = TokenBucket(safe_rate)
                self._buckets[key] = bucket
            elif abs(bucket.rate - safe_rate) > 1e-9:
                # Preserve existing token balance/debt instead of resetting to full capacity.
                bucket.rate = safe_rate
                bucket.capacity = max(1.0, safe_rate)
                bucket.tokens = min(bucket.tokens, bucket.capacity)
        await bucket.acquire()
