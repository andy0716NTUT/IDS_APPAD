"""Restore frozen synthetic raw evidence without replacing different local files."""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import zipfile

from experiments.common import ROOT

ARCHIVE = ROOT / "results/evidence/core-20261130.zip"
SHA256 = "81ac205e03eba5e61561d3e74910392292b91968f50a7827a662fb0ae0a88eca"


def unpack(destination=ROOT):
    destination = Path(destination).resolve()
    if hashlib.sha256(ARCHIVE.read_bytes()).hexdigest() != SHA256:
        raise ValueError("Evidence archive hash mismatch")
    members = []
    with zipfile.ZipFile(ARCHIVE) as archive:
        for item in archive.infolist():
            target = (destination / item.filename).resolve()
            if not target.is_relative_to(destination) or not item.filename.startswith(("results/raw/", "measured-source/")):
                raise ValueError("Unexpected archive path")
            data = archive.read(item)
            if target.exists() and target.read_bytes() != data:
                raise FileExistsError(f"Preserve differing local evidence: {target}")
            members.append((target, data))
        # Validate the entire archive before creating any files.
        for target, data in members:
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(data)
    return len(members)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--destination", type=Path, default=ROOT)
    args = parser.parse_args()
    print(f"Verified/restored {unpack(args.destination)} frozen evidence/source files")
