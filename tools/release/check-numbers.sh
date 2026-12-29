#!/bin/sh
# Refuse a release whose kernel or image has a release number that is not new.
#
#   sh tools/release/check-numbers.sh CPU_BUNDLE DEBIAN_IMAGE_DIR
#
# The guest kernel and the Debian image have signed release numbers of their own. A host
# takes one only when its number is higher than the one it has. A clean build machine
# starts at 1 again, and then no host would get the new image. published.txt has the
# numbers of the published releases. SCURO_RELEASE_NUMBERS names another file, for a
# test build with test keys. The list must have the kernel and the image of each release,
# or an old number could look new. A list for tests with no release has the line "none".
# The kernels and images for 64-bit ARM have numbers of their own, on lines that end in arm64.
set -eu

if [ "$#" -ne 2 ]; then
  echo "Usage: sh tools/release/check-numbers.sh CPU_BUNDLE DEBIAN_IMAGE_DIR" >&2
  exit 2
fi
here=$(cd "$(dirname "$0")" && pwd)
exec python3 -I - "$1" "$2" "${SCURO_RELEASE_NUMBERS:-$here/published.txt}" "$here/../../VERSION" <<'PY'
import hashlib
import json
from pathlib import Path
import sys
import tarfile

bundle, image, published, version = map(Path, sys.argv[1:])
version = version.read_text().strip()
with tarfile.open(bundle) as tar:
    manifests = {"kernel": tar.extractfile("manifest.json").read()}
manifests["image"] = (image / "manifest.json").read_bytes()

# A host never gets the files of another architecture, so each counts for itself.
arches = {what: json.loads(data).get("architecture") or "amd64" for what, data in manifests.items()}
arch = arches["kernel"]
if arches["image"] != arch or arch not in ("amd64", "arm64"):
    sys.exit(f"The kernel is for {arch}, and the image is for {arches['image']}")

last = {"kernel": (0, "", ""), "image": (0, "", "")}
releases, numbers, none = {}, {}, False
for number, line in enumerate(published.read_text().splitlines(), 1):
    fields = line.split()
    if not fields or fields[0].startswith("#"):
        continue
    if fields == ["none"]:
        none = True
        continue
    line_arch = "arm64" if fields[4:] == ["arm64"] else "amd64"
    if len(fields) != (5 if line_arch == "arm64" else 4) or fields[1] not in last or not fields[2].isdigit() or len(fields[3]) != 64:
        sys.exit(f"{published}: line {number} is not VERSION kernel|image RELEASE SHA256 [arm64]")
    if fields[0] == version:
        sys.exit(f"{version} is already published. Put the next version in VERSION")
    release = fields[0] + (" for arm64" if line_arch == "arm64" else "")
    has = releases.setdefault(release, set())
    if fields[1] in has:
        sys.exit(f"{published}: line {number} gives the {fields[1]} of {release} again")
    has.add(fields[1])
    # A release can ship the kernel or image of an earlier one, but one number is one build.
    if numbers.setdefault((line_arch, fields[1], int(fields[2])), fields[3]) != fields[3]:
        sys.exit(f"{published}: line {number} gives {fields[1]} release {fields[2]} another SHA-256 than an earlier line")
    if line_arch == arch:
        last[fields[1]] = max(last[fields[1]], (int(fields[2]), fields[3], fields[0]))

for name, has in releases.items():
    for what in last:
        if what not in has:
            sys.exit(f"{published}: the {what} of {name} is missing")
if none == bool(releases):
    sys.exit(f"{published}: the list needs the published releases, or only the line \"none\" for a test")

failed = False
for what, data in manifests.items():
    release = json.loads(data)["release"]
    highest, digest, name = last[what]
    if release > highest:
        print(f"{what} release {release}: higher than every published one ({highest})")
    elif release == highest and hashlib.sha256(data).hexdigest() == digest:
        print(f"{what} release {release}: the same {what} as in {name}")
    else:
        failed = True
        print(f"The {what} has release {release}, and {name} has {highest}. "
              f"Sign it with release {highest + 1} or higher, or no host gets it", file=sys.stderr)
sys.exit(failed)
PY
