#!/usr/bin/env python3
"""Copy the signed release payload from a CPU archive into a private directory."""

import shutil
import sys
import tarfile
from pathlib import Path

LIMITS = {
    "cpu.tar": 512 << 20,
    "debian/manifest.json": 1 << 20,
    "debian/manifest.sig": 1 << 20,
    "debian/vmlinuz": 256 << 20,
    "debian/root.raw": 1 << 30,
}


def extract(archive, dest):
    dest.mkdir()
    (dest / "debian").mkdir()
    copied = set()
    with tarfile.open(archive, "r|gz") as stream:
        for member in stream:
            prefix = "scuro/release/"
            if not member.name.startswith(prefix):
                continue
            name = member.name[len(prefix):]
            if name not in LIMITS:
                continue
            if name in copied or not member.isreg() or not 0 < member.size <= LIMITS[name]:
                raise ValueError(f"invalid release archive member: {member.name}")
            with stream.extractfile(member) as source, (dest / name).open("xb") as out:
                shutil.copyfileobj(source, out)
            copied.add(name)
    if missing := LIMITS.keys() - copied:
        raise ValueError(f"release archive is missing {', '.join(sorted(missing))}")


if __name__ == "__main__":
    try:
        extract(Path(sys.argv[1]), Path(sys.argv[2]))
    except (OSError, tarfile.TarError, ValueError) as exc:
        sys.exit(f"scuro: {exc}")
