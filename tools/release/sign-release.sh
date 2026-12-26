#!/bin/sh
# Sign or verify a release's SHA256SUMS with a dedicated hybrid Scuro key.
#
#   sh tools/release/sign-release.sh sign   DIR PRIVATE_KEY      writes DIR/SHA256SUMS.sig
#   sh tools/release/sign-release.sh sign-qualified DIR PRIVATE_KEY RESULT.json
#   sh tools/release/sign-release.sh verify DIR PUBLIC_KEY  checks the signature and every file
#   sh tools/release/sign-release.sh sign-ssh DIR SSH_PRIVATE_KEY   writes DIR/SHA256SUMS.sshsig
#   sh tools/release/sign-release.sh verify-ssh DIR ALLOWED_SIGNERS checks that OpenSSH signature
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
  sign:3|sign-qualified:4|verify:3|sign-ssh:3|verify-ssh:3) ;;
  *) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//' >&2; exit 2 ;;
esac
mode=$1
case "$mode" in
  *-ssh) ;;
  *) scuro=$(realpath -e -- "${SCURO_RELEASE_SCURO:-$repo/bin/scuro}") ;;
esac
dir=$(realpath -e -- "$2")
key=$(realpath -e -- "$3")
[ "$mode" != sign-qualified ] || result=$(realpath -e -- "$4")
cd "$dir"

case "$mode" in
  sign|sign-qualified)
    tmp=$(mktemp -d .scuro-sign.XXXXXXXX)
    trap 'rm -rf -- "$tmp"' EXIT
    sums=SHA256SUMS
    if [ "$mode" = sign-qualified ]; then
      sums="$tmp/SHA256SUMS"
      python3 - "$result" "$tmp" > "$sums" <<'PY'
import hashlib
import json
from pathlib import Path
import re
import sys

def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()

evidence = json.loads(Path(sys.argv[1]).read_text())
if (evidence.get("result") != "pass" or evidence.get("official_release") is not True
        or evidence.get("first_run") is not True or evidence.get("resumed_from") is not None):
    sys.exit("Expected a passing fresh-host official first-run result")
kernel = re.fullmatch(r"([0-9]+\.[0-9]+\.[0-9]+)-scuro-cpu", evidence.get("kernel", ""))
if not kernel:
    sys.exit("Expected the qualified CPU kernel version in the lab result")
version = kernel[1]
archive = "scuro-cpu-x86_64.tar.gz"
config = f"scuro-kernel-cpu-{version}.config"
names = [archive, config, f"linux-{version}-scuro-cpu-source.tar.xz",
         "scuro-release-materials.tar.gz"]
for pattern in (r"scuro_[a-zA-Z0-9.+_~\-]+\.deb",
                r"scuro-[a-zA-Z0-9.+_~\-]+\.rpm",
                r"scuro-[a-zA-Z0-9.+_~\-]+\.pkg\.tar\.zst"):
    matches = [path.name for path in Path().iterdir() if re.fullmatch(pattern, path.name)]
    if len(matches) != 1:
        sys.exit(f"Expected exactly one asset matching {pattern}")
    names.extend(matches)
expected = set(names) | {"SHA256SUMS", "SHA256SUMS.sig", "SHA256SUMS.sshsig", sys.argv[2]}
extra = sorted(path.name for path in Path().iterdir() if path.name not in expected)
if extra:
    sys.exit(f"Unexpected entries in the release directory: {', '.join(extra)}")
hashes = {}
for name in sorted(names):
    path = Path(name)
    if path.is_symlink() or not path.is_file():
        sys.exit(f"Expected a regular release asset: {name}")
    hashes[name] = digest(path)
if hashes[archive] != evidence.get("archive_sha256"):
    sys.exit("The standalone archive differs from the qualified candidate")
if hashes[config] != evidence.get("kernel_config_sha256"):
    sys.exit("The kernel config differs from the qualified candidate")
for name, sha in hashes.items():
    print(f"{sha}  {name}")
PY
    else
      sha256sum --strict -c --quiet "$sums" || { echo "A listed file does not match SHA256SUMS" >&2; exit 1; }
      if [ -e scuro-cpu-x86_64.tar.gz ]; then
        archive_hash=${SCURO_QUALIFIED_ARCHIVE_SHA256:?set this to the archive SHA-256 recorded during candidate qualification}
        if [ "${#archive_hash}" -ne 64 ] || ! grep -Fxq -- "$archive_hash  scuro-cpu-x86_64.tar.gz" "$sums"; then
          echo "The archive in SHA256SUMS differs from the qualified candidate" >&2
          exit 1
        fi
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
