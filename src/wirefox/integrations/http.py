"""HTTP client with timeouts, retries, backoff, rate-limit handling and body caps."""

from __future__ import annotations

import asyncio
import json
import random
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from typing import Any

import httpx

from wirefox.core.config import Settings
from wirefox.core.errors import ExecutionError
from wirefox.core.sanitization import redact_text
from wirefox.utils.logging import get_logger

log = get_logger(__name__)

RETRY_STATUSES = {429, 500, 502, 503, 504}


@dataclass
class HttpResponse:
    status_code: int
    headers: dict[str, str]
    text: str
    url: str
    truncated: bool = False


def redact_url(url: str) -> str:
    parts = httpx.URL(url)
    return str(parts.copy_with(query=None, fragment=None))


class HttpClient:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._client: httpx.AsyncClient | None = None
        self._lock = asyncio.Lock()

    async def start(self) -> None:
        async with self._lock:
            if self._client is None:
                self._client = httpx.AsyncClient(
                    timeout=httpx.Timeout(self.settings.http_timeout_seconds),
                    verify=self.settings.http_verify_tls,
                    trust_env=self.settings.http_trust_env,
                    follow_redirects=False,
                    headers={
                        "User-Agent": self.settings.user_agent,
                        "Accept": "application/json, text/plain, */*",
                    },
                )

    async def close(self) -> None:
        async with self._lock:
            if self._client is not None:
                await self._client.aclose()
                self._client = None

    async def request(
        self,
        method: str,
        url: str,
        *,
        params: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        json_body: Any = None,
        data: Any = None,
        expected_status: tuple[int, ...] = (200,),
        retries: int | None = None,
        max_bytes: int | None = None,
        timeout: float | None = None,
    ) -> HttpResponse:
        await self.start()
        assert self._client is not None
        attempts = self.settings.http_max_retries if retries is None else retries
        limit = max_bytes or self.settings.http_max_response_bytes
        safe_url = redact_url(url)
        last_error: Exception | None = None

        for attempt in range(attempts + 1):
            try:
                request = self._client.build_request(
                    method,
                    url,
                    params=params,
                    headers=headers,
                    json=json_body,
                    data=data,
                    timeout=timeout or self.settings.http_timeout_seconds,
                )
                response = await self._client.send(request, stream=True)
                try:
                    status = response.status_code
                    if status in RETRY_STATUSES and attempt < attempts:
                        delay = self._retry_delay(response, attempt)
                        await response.aclose()
                        log.warning(
                            "http_retry",
                            extra={"url": safe_url, "status": status, "attempt": attempt + 1, "delay": delay},
                        )
                        await asyncio.sleep(delay)
                        continue
                    body, truncated = await self._read_capped(response, limit)
                    text = body.decode("utf-8", errors="replace")
                    result = HttpResponse(
                        status_code=status,
                        headers={k.lower(): v for k, v in response.headers.items()},
                        text=text,
                        url=safe_url,
                        truncated=truncated,
                    )
                finally:
                    await response.aclose()

                if result.status_code not in expected_status:
                    snippet = redact_text(result.text[:1000])
                    raise ExecutionError(
                        f"HTTP {result.status_code} from {safe_url}",
                        details={"status": result.status_code, "body": snippet, "truncated": truncated},
                    )
                return result
            except ExecutionError:
                raise
            except httpx.TimeoutException as exc:
                last_error = exc
                if attempt < attempts:
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                raise ExecutionError(f"timeout calling {safe_url}") from exc
            except httpx.HTTPError as exc:
                last_error = exc
                if attempt < attempts:
                    await asyncio.sleep(self._backoff(attempt))
                    continue
                raise ExecutionError(f"HTTP request failed for {safe_url}: {redact_text(str(exc))}") from exc

        raise ExecutionError(f"HTTP request failed for {safe_url}: {redact_text(str(last_error or ''))}")

    async def get_json(self, url: str, **kwargs: Any) -> Any:
        response = await self.request("GET", url, **kwargs)
        return self._parse_json(response)

    async def post_json(self, url: str, **kwargs: Any) -> Any:
        response = await self.request("POST", url, **kwargs)
        return self._parse_json(response)

    @staticmethod
    def _parse_json(response: HttpResponse) -> Any:
        if response.truncated:
            raise ExecutionError(f"response from {response.url} exceeded the configured size limit")
        try:
            return json.loads(response.text)
        except json.JSONDecodeError as exc:
            raise ExecutionError(
                f"invalid JSON from {response.url}",
                details={"body": redact_text(response.text[:500])},
            ) from exc

    @staticmethod
    async def _read_capped(response: httpx.Response, limit: int) -> tuple[bytes, bool]:
        chunks: list[bytes] = []
        size = 0
        truncated = False
        async for block in response.aiter_bytes():
            if size < limit:
                remaining = limit - size
                chunks.append(block[:remaining])
                if len(block) > remaining:
                    truncated = True
            else:
                truncated = True
            size += len(block)
        return b"".join(chunks), truncated

    @staticmethod
    def _backoff(attempt: int) -> float:
        return min(30.0, (2 ** attempt) + random.uniform(0, 0.5))

    @staticmethod
    def _retry_delay(response: httpx.Response, attempt: int) -> float:
        retry_after = response.headers.get("retry-after")
        if retry_after:
            try:
                return min(30.0, max(0.0, float(retry_after)))
            except ValueError:
                try:
                    target = parsedate_to_datetime(retry_after)
                    if target.tzinfo is None:
                        target = target.replace(tzinfo=UTC)
                    return min(30.0, max(0.0, (target - datetime.now(UTC)).total_seconds()))
                except (TypeError, ValueError):
                    pass
        return min(30.0, (2 ** attempt) + random.uniform(0, 0.5))
