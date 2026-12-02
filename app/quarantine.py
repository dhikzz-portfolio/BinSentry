from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
import os, secrets, shutil
from typing import BinaryIO, Iterator

@dataclass
class QuarantinedItem:
    path: Path
    original_name: str

class QuarantineManager:
    def __init__(self, root: Path, max_bytes: int = 50 * 1024 * 1024):
        self.root = Path(root).resolve(); self.max_bytes = max_bytes
        self.root.mkdir(parents=True, exist_ok=True)
    @contextmanager
    def store(self, stream: BinaryIO, filename: str) -> Iterator[QuarantinedItem]:
        name = Path(filename or '').name
        if not name or name in {'.', '..'} or name != filename or '\x00' in name:
            raise ValueError('invalid filename')
        target = self.root / (secrets.token_hex(16) + '.upload')
        total = 0
        try:
            with target.open('xb') as out:
                try:
                    target.chmod(0o400)
                except OSError:
                    pass
                while True:
                    chunk = stream.read(1024 * 1024)
                    if not chunk: break
                    total += len(chunk)
                    if total > self.max_bytes: raise ValueError('file exceeds maximum size')
                    out.write(chunk)
            target.chmod(0o400)
            yield QuarantinedItem(target, name)
        finally:
            # Windows refuses to remove read-only files; restore owner-write
            # only during cleanup, never while the sample is exposed.
            try:
                target.chmod(0o600)
                target.unlink(missing_ok=True)
            except OSError:
                pass

