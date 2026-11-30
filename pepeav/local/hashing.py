"""Hashes SHA-256, SHA-1 y MD5 de un archivo, en una sola lectura. Solo lee bytes."""

import hashlib
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class Hashes:
    sha256: str
    sha1: str
    md5: str


def hash_bytes(data: bytes) -> Hashes:
    return Hashes(hashlib.sha256(data).hexdigest(), hashlib.sha1(data).hexdigest(), hashlib.md5(data).hexdigest())


def compute_hashes(path: Path, chunk_size: int = 1024 * 1024) -> Hashes:
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    md5 = hashlib.md5()
    with open(path, "rb") as f:
        while chunk := f.read(chunk_size):
            sha256.update(chunk)
            sha1.update(chunk)
            md5.update(chunk)
    return Hashes(sha256.hexdigest(), sha1.hexdigest(), md5.hexdigest())
