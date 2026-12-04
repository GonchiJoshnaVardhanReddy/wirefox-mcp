"""Hash-verified evidence storage with integrity checks."""

from __future__ import annotations

import asyncio
import hashlib
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path

from wirefox.core.config import Settings
from wirefox.core.errors import InputValidationError, NotFoundError
from wirefox.core.sanitization import safe_filename
from wirefox.schemas.common import EvidenceRef, stable_id


class EvidenceStore:
    def __init__(self, settings: Settings) -> None:
        self.settings = settings
        self.root = (settings.data_dir / "evidence").resolve()
        self.root.mkdir(parents=True, exist_ok=True)

    async def save_bytes(
        self,
        data: bytes,
        *,
        kind: str,
        engagement_id: str,
        scan_id: str | None = None,
        description: str = "",
        filename: str = "artifact.bin",
    ) -> EvidenceRef:
        if len(data) > 256 * 1024 * 1024:
            raise InputValidationError("evidence exceeds 256 MiB limit")
        digest = hashlib.sha256(data).hexdigest()
        evidence_id = stable_id("ev", engagement_id, scan_id, kind, digest, datetime.now(UTC).isoformat())
        directory = self.root / safe_filename(engagement_id) / safe_filename(scan_id or "manual")
        directory.mkdir(parents=True, exist_ok=True)
        target = directory / f"{evidence_id}-{safe_filename(filename)}"
        await asyncio.to_thread(target.write_bytes, data)
        try:
            os.chmod(target, 0o600)
        except OSError:
            pass
        relative = target.relative_to(self.settings.data_dir.resolve()).as_posix()
        return EvidenceRef(
            id=evidence_id,
            kind=kind,
            sha256=digest,
            size=len(data),
            path=relative,
            description=description[:2000],
        )

    async def save_text(self, text: str, **kwargs) -> EvidenceRef:
        return await self.save_bytes(text.encode("utf-8", errors="replace"), **kwargs)

    def _resolve(self, ref: EvidenceRef) -> Path:
        path = (self.settings.data_dir / ref.path).resolve()
        if self.root not in path.parents and path != self.root:
            raise InputValidationError("evidence path escapes the evidence root")
        return path

    async def read(self, ref: EvidenceRef, *, max_bytes: int = 32 * 1024 * 1024) -> bytes:
        path = self._resolve(ref)
        if not path.exists():
            raise NotFoundError(f"evidence file missing: {ref.path}")
        if path.stat().st_size > max_bytes:
            raise InputValidationError("evidence file exceeds read limit")
        return await asyncio.to_thread(path.read_bytes)

    async def verify(self, ref: EvidenceRef) -> bool:
        try:
            data = await self.read(ref, max_bytes=256 * 1024 * 1024)
        except (NotFoundError, InputValidationError):
            return False
        return hashlib.sha256(data).hexdigest() == ref.sha256

    async def purge_before(self, retention_days: int) -> int:
        cutoff = datetime.now(UTC) - timedelta(days=retention_days)
        removed = 0
        for path in self.root.rglob("*"):
            if not path.is_file():
                continue
            try:
                modified = datetime.fromtimestamp(path.stat().st_mtime, UTC)
            except OSError:
                continue
            if modified < cutoff:
                try:
                    path.unlink()
                    removed += 1
                except OSError:
                    continue
        return removed
