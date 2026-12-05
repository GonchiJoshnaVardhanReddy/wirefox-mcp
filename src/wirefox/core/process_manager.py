"""Async subprocess execution with limits, timeouts and process-tree cancellation."""

from __future__ import annotations

import asyncio
import os
import signal
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from wirefox.core.config import Settings
from wirefox.core.errors import ExecutionError, ExecutionTimeoutError
from wirefox.utils.logging import get_logger

log = get_logger(__name__)


@dataclass
class CommandOutput:
    argv: list[str]
    returncode: int | None
    stdout: str
    stderr: str
    duration_ms: int
    timed_out: bool = False
    cancelled: bool = False
    truncated: bool = False
    env_keys: list[str] = field(default_factory=list)


class ProcessManager:
    """Runs argument arrays only; never invokes a shell."""

    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self._processes: dict[str, asyncio.subprocess.Process] = {}
        self._cancelled: set[str] = set()
        self._lock = asyncio.Lock()

    async def run(
        self,
        argv: list[str],
        *,
        job_id: str,
        timeout: float | None = None,
        cwd: Path | None = None,
        env: dict[str, str] | None = None,
        max_output_bytes: int | None = None,
        input_text: str | None = None,
    ) -> CommandOutput:
        if not argv or not all(isinstance(part, str) for part in argv):
            raise ExecutionError("argv must be a non-empty list of strings")
        if any("\x00" in part for part in argv):
            raise ExecutionError("argv contains a NUL byte")

        limit = max_output_bytes or self.settings.max_output_bytes
        child_env = env if env is not None else self.settings.tool_environment()
        kwargs: dict[str, Any] = {}
        if os.name == "nt":
            kwargs["creationflags"] = 0x00000200  # CREATE_NEW_PROCESS_GROUP
        else:
            kwargs["start_new_session"] = True

        started = time.monotonic()
        try:
            process = await asyncio.create_subprocess_exec(
                *argv,
                stdin=asyncio.subprocess.PIPE if input_text is not None else asyncio.subprocess.DEVNULL,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(cwd) if cwd else None,
                env=child_env,
                **kwargs,
            )
        except FileNotFoundError as exc:
            raise ExecutionError(f"binary not found: {argv[0]}") from exc
        except OSError as exc:
            raise ExecutionError(f"failed to start {argv[0]}: {exc}") from exc

        if input_text is not None and process.stdin is not None:
            try:
                process.stdin.write(input_text.encode("utf-8"))
                await process.stdin.drain()
            except (BrokenPipeError, ConnectionResetError):
                pass
            finally:
                process.stdin.close()

        async with self._lock:
            self._processes[job_id] = process

        stdout_chunks: list[bytes] = []
        stderr_chunks: list[bytes] = []
        truncated = False

        async def drain(stream: asyncio.StreamReader, chunks: list[bytes], cap: int) -> None:
            nonlocal truncated
            size = 0
            while True:
                block = await stream.read(65536)
                if not block:
                    break
                if size < cap:
                    remaining = cap - size
                    chunks.append(block[:remaining])
                    if len(block) > remaining:
                        truncated = True
                else:
                    truncated = True
                size += len(block)

        timed_out = False
        was_cancelled = False
        try:
            readers = asyncio.gather(
                drain(process.stdout, stdout_chunks, limit),  # type: ignore[arg-type]
                drain(process.stderr, stderr_chunks, limit),  # type: ignore[arg-type]
            )
            try:
                await asyncio.wait_for(process.wait(), timeout=timeout or self.settings.default_timeout_seconds)
            except TimeoutError:
                timed_out = True
                await self._kill(process)
                await process.wait()
            except asyncio.CancelledError:
                await self._kill(process)
                readers.cancel()
                await asyncio.gather(readers, return_exceptions=True)
                try:
                    await asyncio.wait_for(process.wait(), timeout=2)
                except (TimeoutError, ProcessLookupError):
                    pass
                raise
            await readers
        finally:
            async with self._lock:
                was_cancelled = job_id in self._cancelled
                self._processes.pop(job_id, None)
                self._cancelled.discard(job_id)

        duration = int((time.monotonic() - started) * 1000)
        output = CommandOutput(
            argv=argv,
            returncode=process.returncode,
            stdout=b"".join(stdout_chunks).decode("utf-8", errors="replace"),
            stderr=b"".join(stderr_chunks).decode("utf-8", errors="replace"),
            duration_ms=duration,
            timed_out=timed_out,
            cancelled=was_cancelled,
            truncated=truncated,
            env_keys=sorted(child_env),
        )
        if timed_out:
            raise ExecutionTimeoutError(
                f"{argv[0]} timed out after {timeout or self.settings.default_timeout_seconds}s",
                details={"argv": argv, "stderr": output.stderr[-2000:]},
            )
        return output

    async def cancel(self, job_id: str) -> bool:
        async with self._lock:
            process = self._processes.get(job_id)
            if process is None:
                return False
            self._cancelled.add(job_id)
        await self._kill(process)
        return True

    async def cancel_all(self) -> int:
        async with self._lock:
            processes = list(self._processes.items())
        for job_id, process in processes:
            async with self._lock:
                self._cancelled.add(job_id)
            await self._kill(process)
        return len(processes)

    @staticmethod
    async def _kill(process: asyncio.subprocess.Process) -> None:
        if os.name == "nt":
            if process.returncode is not None:
                return
            try:
                killer = await asyncio.create_subprocess_exec(
                    "taskkill", "/PID", str(process.pid), "/T", "/F",
                    stdout=asyncio.subprocess.DEVNULL,
                    stderr=asyncio.subprocess.DEVNULL,
                )
                await asyncio.wait_for(killer.wait(), timeout=10)
            except (OSError, TimeoutError):
                pass
            if process.returncode is None:
                try:
                    process.kill()
                except ProcessLookupError:
                    pass
        else:
            try:
                os.killpg(os.getpgid(process.pid), signal.SIGKILL)  # type: ignore[attr-defined]
            except (ProcessLookupError, PermissionError):
                if process.returncode is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
