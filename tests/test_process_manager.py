"""Subprocess safety: argv arrays, output caps, timeouts and stdin."""

from __future__ import annotations

import sys

import pytest

from wirefox.core.config import Settings
from wirefox.core.errors import ExecutionError, ExecutionTimeoutError
from wirefox.core.process_manager import ProcessManager


async def test_runs_argv_without_shell(settings: Settings) -> None:
    runner = ProcessManager(settings)
    output = await runner.run(
        [sys.executable, "-c", "import sys; print('hello', sys.argv[1])", "wirefox"],
        job_id="argv",
        timeout=30,
    )
    assert output.returncode == 0
    assert "hello wirefox" in output.stdout
    assert output.truncated is False


async def test_stdin_is_forwarded(settings: Settings) -> None:
    runner = ProcessManager(settings)
    output = await runner.run(
        [sys.executable, "-c", "import sys; print(sys.stdin.read().upper())"],
        job_id="stdin",
        timeout=30,
        input_text="wirefox\n",
    )
    assert output.stdout.strip() == "WIREFOX"


async def test_output_cap_truncates(settings: Settings) -> None:
    runner = ProcessManager(settings)
    output = await runner.run(
        [sys.executable, "-c", "print('A' * 10000)"],
        job_id="cap",
        timeout=30,
        max_output_bytes=256,
    )
    assert output.truncated is True
    assert len(output.stdout) <= 256


async def test_timeout_kills_process(settings: Settings) -> None:
    runner = ProcessManager(settings)
    with pytest.raises(ExecutionTimeoutError):
        await runner.run(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            job_id="timeout",
            timeout=0.5,
        )


async def test_empty_argv_rejected(settings: Settings) -> None:
    runner = ProcessManager(settings)
    with pytest.raises(ExecutionError, match="argv"):
        await runner.run([], job_id="empty")
