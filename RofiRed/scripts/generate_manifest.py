#!/usr/bin/env python3
"""Regenerate integrity/policy.manifest.json from the current policy/ files.

Run this after any edit to a file under policy/ (including adding a new
file such as arsenal.json) so VerifyPolicy.sh keeps matching reality.

Usage:
    python3 scripts/generate_manifest.py
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
POLICY_DIR = PROJECT_ROOT / "policy"
MANIFEST_PATH = PROJECT_ROOT / "integrity" / "policy.manifest.json"

# Every file under policy/ that participates in the integrity check.
# Add a new filename here when you add a new policy file.
TRACKED_FILES = [
    "policy/MissionPolicy.md",
    "policy/policy.json",
    "policy/scope.json",
    "policy/arsenal.json",
]


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def main() -> int:
    entries = []
    missing = []
    for rel in TRACKED_FILES:
        full = PROJECT_ROOT / rel
        if not full.is_file():
            missing.append(rel)
            continue
        entries.append({"file": rel, "hash": sha256_of(full)})

    if missing:
        print(f"ERROR: missing tracked file(s): {', '.join(missing)}", file=sys.stderr)
        return 1

    manifest = {
        "manifest_name": "RofiRed policy integrity manifest",
        "algorithm": "sha256",
        "policy_version": "1.2",
        "files": entries,
    }

    MANIFEST_PATH.parent.mkdir(parents=True, exist_ok=True)
    MANIFEST_PATH.write_text(json.dumps(manifest, indent=4) + "\n", encoding="utf-8")
    print(f"Wrote {MANIFEST_PATH} with {len(entries)} file(s).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
