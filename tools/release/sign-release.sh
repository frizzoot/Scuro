#!/bin/sh
# Sign or verify a release's SHA256SUMS with a dedicated hybrid Scuro key.
#
#   sh tools/release/sign-release.sh sign   DIR PRIVATE_KEY      writes DIR/SHA256SUMS.sig
#   sh tools/release/sign-release.sh sign-qualified DIR PRIVATE_KEY RESULT.json [RESULT.json]
#   sh tools/release/sign-release.sh verify DIR PUBLIC_KEY  checks the signature and every file
#   sh tools/release/sign-release.sh sign-ssh DIR SSH_PRIVATE_KEY   writes DIR/SHA256SUMS.sshsig
#   sh tools/release/sign-release.sh verify-ssh DIR ALLOWED_SIGNERS checks that OpenSSH signature
#
# sign-qualified takes one result for each architecture in DIR.
#
# The OpenSSH signature lets a person check SHA256SUMS with ssh-keygen alone, before
# any Scuro program is built. Use the maintainer's tag-signing key for it.
#
# Make the release key once, offline, and keep a backup off the machine:
#   scuro image keygen -dir ~/.config/scuro-release
# Publish the public key (the .pub file) with the project so anyone can verify.
# Use the generated image-signing.key and image-signing.pub only for releases.
set -eu

repo=$(cd "$(dirname "$0")/../.." && pwd)
case "${1:-}:$#" in
  sign:3|sign-qualified:4|sign-qualified:5|verify:3|sign-ssh:3|verify-ssh:3) ;;
  *) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
mode=$1
case "$mode" in
  *-ssh) ;;
  *) scuro=$(realpath -e -- "${SCURO_RELEASE_SCURO:-$repo/bin/scuro}") ;;
esac
dir=$(realpath -e -- "$2")
key=$(realpath -e -- "$3")
if [ "$mode" = sign-qualified ]; then
  result=$(realpath -e -- "$4")
  second=
  [ "$#" -lt 5 ] || second=$(realpath -e -- "$5")
fi
cd "$dir"

case "$mode" in
  sign|sign-qualified)
    tmp=$(mktemp -d .scuro-sign.XXXXXXXX)
    trap 'rm -rf -- "$tmp"' EXIT
    sums=SHA256SUMS
    if [ "$mode" = sign-qualified ]; then
      sums="$tmp/SHA256SUMS"
      python3 - "$tmp" "$result" ${second:+"$second"} > "$sums" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

# The file names of each architecture: the archive, the end of the kernel config, and one
# package of each format.
ARCHES = {
    "amd64": ("scuro-cpu-x86_64.tar.gz", "", ("_amd64.deb", ".x86_64.rpm", "-x86_64.pkg.tar.zst")),
    "arm64": ("scuro-cpu-arm64.tar.gz", "-arm64", ("_arm64.deb", ".aarch64.rpm", "-aarch64.pkg.tar.zst")),
}
present = {path.name for path in Path().iterdir()}
names = {"scuro-release-materials.tar.gz"}
wanted = {}  # file name: the SHA-256 that was tested, and what to say when it differs
seen = set()
for file in sys.argv[2:]:
    evidence = json.loads(Path(file).read_text())
    arch = evidence.get("architecture")
    if arch not in ARCHES or arch in seen:
        sys.exit("Expected one result for each architecture, with \"architecture\": \"amd64\" or \"arm64\"")
    seen.add(arch)
    if (evidence.get("result") != "pass" or evidence.get("official_release") is not True
            or evidence.get("first_run") is not True or evidence.get("resumed_from") is not None):
        sys.exit(f"Expected a passing fresh-host official first-run result for {arch}")
    kernel = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)-scuro-cpu", evidence.get("kernel", ""))
    if not kernel:
        sys.exit(f"Expected the qualified CPU kernel version in the lab result for {arch}")
    version = kernel[1]
    archive, suffix, ends = ARCHES[arch]
    config = f"scuro-kernel-cpu-{version}{suffix}.config"
    names |= {archive, config, f"linux-{version}-scuro-cpu-source.tar.xz"}
    wanted[archive] = (evidence.get("archive_sha256"), "The standalone archive")
    wanted[config] = (evidence.get("kernel_config_sha256"), "The kernel config")
    tested = evidence.get("packages")
    if arch == "arm64" and (not isinstance(tested, dict) or not tested):
        sys.exit("Expected the tested packages with their SHA-256 in the lab result for arm64")
    for end in ends:
        pattern = r"scuro[_\-][a-zA-Z0-9.+_~\-]+" + re.escape(end)
        matches = [name for name in present if re.fullmatch(pattern, name)]
        # Every x86-64 format is in each release. For ARM, only the formats that were tested are.
        if len(matches) > 1 or not matches and arch == "amd64":
            sys.exit(f"Expected exactly one asset matching {pattern}")
        names.update(matches)
        if tested is not None:
            for name in matches:
                wanted[name] = (tested.get(name), "The package")
    for name in tested or {}:
        if name not in names:
            sys.exit(f"The tested package is not in the release directory: {name}")
if "amd64" not in seen:
    sys.exit("Expected a result for amd64")
expected = names | {"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.sshsig", sys.argv[1]}
extra = sorted(present - expected)
if extra:
    sys.exit(f"Unexpected entries in the release directory: {', '.join(extra)}")
hashes = {}
for name in sorted(names):
    path = Path(name)
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Expected a regular release asset: {name}")
    hashes[name] = digest(path)
for name, (sha, what) in wanted.items():
    if hashes[name] != sha:
        sys.exit(f"{what} differs from the qualified candidate: {name}")
for name, sha in hashes.items():
    print(f"{sha}  {name}")
PY
    else
      sha256sum --strict -c --quiet "$sums" || { echo "A listed file does not match SHA256SUMS" >&2; exit 1; }
      qualified() {
        if [ "${#2}" -ne 64 ] || ! grep -Fxq -- "$2  $1" "$sums"; then
          echo "The archive $1 in SHA256SUMS differs from the qualified candidate" >&2
          exit 1
        fi
      }
      if [ -e scuro-cpu-x86_64.tar.gz ]; then
        qualified scuro-cpu-x86_64.tar.gz "${SCURO_QUALIFIED_ARCHIVE_SHA256:?set this to the archive SHA-256 recorded during candidate qualification}"
      fi
      if [ -e scuro-cpu-arm64.tar.gz ]; then
        qualified scuro-cpu-arm64.tar.gz "${SCURO_QUALIFIED_ARM_ARCHIVE_SHA256:?set this to the ARM archive SHA-256 recorded during candidate qualification}"
      fi
    fi
    "$scuro" release sign -key "$key" -sums "$sums" > "$tmp/SHA256SUMS.sig"
    chmod 0644 "$tmp/SHA256SUMS.sig"
    if [ "$mode" = sign-qualified ]; then
      chmod 0644 "$sums"
      mv -fT -- "$sums" SHA256SUMS
    fi
    mv -fT -- "$tmp/SHA256SUMS.sig" SHA256SUMS.sig
    echo "Signed: $dir/SHA256SUMS.sig"
    ;;
  verify)
    [ -f SHA256SUMS.sig ] || { echo "No SHA256SUMS.sig in $dir" >&2; exit 1; }
    "$scuro" release verify -key "$key" -sums SHA256SUMS -signature SHA256SUMS.sig -all
    echo "Verified: signature and all files"
    ;;
  sign-ssh)
    [ -f SHA256SUMS ] || { echo "No SHA256SUMS in $dir" >&2; exit 1; }
    tmp=$(mktemp -d .scuro-sign.XXXXXXXX)
    trap 'rm -rf -- "$tmp"' EXIT
    cp SHA256SUMS "$tmp/SHA256SUMS"
    ssh-keygen -Y sign -f "$key" -n scuro-release "$tmp/SHA256SUMS" > /dev/null
    chmod 0644 "$tmp/SHA256SUMS.sig"
    mv -fT -- "$tmp/SHA256SUMS.sig" SHA256SUMS.sshsig
    echo "Signed: $dir/SHA256SUMS.sshsig"
    ;;
  verify-ssh)
    [ -f SHA256SUMS.sshsig ] || { echo "No SHA256SUMS.sshsig in $dir" >&2; exit 1; }
    signer=$(awk '!/^#/ && NF { print $1; exit }' "$key")
    [ -n "$signer" ] || { echo "No signer in $key" >&2; exit 1; }
    ssh-keygen -Y verify -f "$key" -I "$signer" -n scuro-release -s SHA256SUMS.sshsig < SHA256SUMS > /dev/null
    sha256sum --strict -c --quiet SHA256SUMS
    echo "Verified: OpenSSH signature and all files"
    ;;
esac
