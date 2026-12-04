"""Evidence is stored by SHA-256 and tampering is detectable."""

from __future__ import annotations

import asyncio
from pathlib import Path

from wirefox.core.config import Settings
from wirefox.core.evidence import EvidenceStore


async def test_evidence_roundtrip_and_verification(settings: Settings) -> None:
    evidence = EvidenceStore(settings)
    ref = await evidence.save_text(
        "raw scanner output\n",
        kind="raw_output",
        engagement_id="eng_test",
        scan_id="scan_test",
        description="unit test",
        filename="raw.txt",
    )
    assert ref.size == len("raw scanner output\n")
    assert len(ref.sha256) == 64
    assert await evidence.verify(ref)
    assert (await evidence.read(ref)).decode() == "raw scanner output\n"


async def test_evidence_tampering_detected(settings: Settings) -> None:
    evidence = EvidenceStore(settings)
    ref = await evidence.save_text(
        "original\n",
        kind="raw_output",
        engagement_id="eng_test",
        scan_id=None,
        filename="raw.txt",
    )
    await asyncio.to_thread(Path(settings.data_dir / ref.path).write_text, "tampered\n", encoding="utf-8")
    assert not await evidence.verify(ref)


async def test_binary_artifacts(settings: Settings) -> None:
    evidence = EvidenceStore(settings)
    ref = await evidence.save_bytes(
        b"\x00\x01\x02artifact",
        kind="tool_artifact",
        engagement_id="eng_test",
        scan_id="scan_test",
        description="binary artifact",
        filename="artifact.bin",
    )
    assert await evidence.verify(ref)
    assert await evidence.read(ref) == b"\x00\x01\x02artifact"
