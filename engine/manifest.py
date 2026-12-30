"""SHA-256 evidence manifest: build a baseline, then verify it later.

A verifier must report a mismatch instead of silently accepting a changed file.
Signing the manifest (Lab 05) is handled in portal/crypto_tools.py.
"""

from __future__ import annotations

import csv
import hashlib
from pathlib import Path

CHUNK = 1 << 16


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def build_manifest(root: Path, files: list[Path], out_csv: Path) -> list[dict]:
    """Hash each file (paths stored relative to root) and write a CSV baseline."""
    rows = [{"path": str(f.relative_to(root)), "sha256": sha256_file(f)} for f in sorted(files)]
    out_csv.parent.mkdir(parents=True, exist_ok=True)
    with out_csv.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["path", "sha256"])
        writer.writeheader()
        writer.writerows(rows)
    return rows


def verify_manifest(root: Path, manifest_csv: Path) -> list[dict]:
    """Compare current files with the baseline. Status is ok | mismatch | missing."""
    results: list[dict] = []
    with manifest_csv.open(newline="", encoding="utf-8") as handle:
        for row in csv.DictReader(handle):
            target = root / row["path"]
            if not target.is_file():
                results.append(
                    {
                        "path": row["path"],
                        "status": "missing",
                        "expected": row["sha256"],
                        "actual": "",
                    }
                )
                continue
            actual = sha256_file(target)
            status = "ok" if actual == row["sha256"] else "mismatch"
            results.append(
                {"path": row["path"], "status": status, "expected": row["sha256"], "actual": actual}
            )
    return results
