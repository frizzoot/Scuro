#!/bin/sh
# Build a signed read-only data volume from a directory, and install it.
#
#   images/build-volume.sh NAME DIR [--no-install]
#
# A policy attaches it with "volumes": [{"name": NAME, "mount": "/models"}].
# Everything in DIR must be readable by the user. Needs erofs-utils and
# cryptsetup-bin (and go in a checkout), and sudo only for the install.
# --no-install stops after writing BUILD/volumes/NAME, where BUILD is build/ in
# a checkout and ~/.cache/scuro otherwise.
set -eu
. "$(dirname "$0")/../packaging/ui.sh"

USAGE="usage: build-volume.sh NAME DIR [--no-install]"
NAME=${1:?$USAGE}
SRC=${2:?$USAGE}
INSTALL=1
case "${3:-}" in
  "") ;;
  --no-install) INSTALL=0 ;;
  *) echo "$USAGE" >&2; exit 2 ;;
esac
case "$NAME" in [a-z]*) ;; *) cli_error "The volume name $NAME is not valid"; exit 1 ;; esac
case "$NAME" in *[!a-z0-9-]*|*-) cli_error "The volume name $NAME is not valid"; exit 1 ;; esac
[ -d "$SRC" ] || { cli_error "Cannot find the directory $SRC"; exit 1; }

ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT="$(build_dir "$ROOT")/volumes/$NAME"
DEST=/var/lib/scuro/volumes/$NAME

if [ -n "${SCURO_VOLUME_BUILDER:-}" ]; then
  SCURO=$SCURO_VOLUME_BUILDER
elif [ -f "$ROOT/go.mod" ]; then
  make -C "$ROOT" build
  SCURO="$ROOT/bin/scuro"
else
  SCURO=$(command -v scuro) || { cli_error "Cannot find the scuro program"; exit 1; }
fi
rm -rf "$OUT"; mkdir -p "$OUT"
RAW="$OUT/volume.raw"
# Fixed timestamp and UUID so the same directory gives the same volume.
# mkfs.erofs writes its banner and statistics to stdout and its errors to
# stderr, so only the errors show.
mkfs.erofs -T0 -U 00000000-0000-0000-0000-000000000000 --all-root "$RAW" "$SRC" >/dev/null

SIZE=$(stat -c %s "$RAW")
BLOCKS=$(( (SIZE + 4095) / 4096 ))
truncate -s $((BLOCKS * 4096)) "$RAW"

# Same layout and reasoning as the image builder (internal/imagebuild).
VSALT=$({ printf '%s\0' "$NAME"; cat "$RAW"; } | sha256sum | cut -d' ' -f1)
veritysetup format --data-blocks="$BLOCKS" --hash-offset=$((BLOCKS * 4096)) --salt="$VSALT" \
  --uuid=00000000-0000-0000-0000-000000000000 "$RAW" "$RAW" > "$OUT/verity.txt"
ROOTHASH=$(awk '/^Root hash:/ {print $3}' "$OUT/verity.txt")
SALT=$(awk '/^Salt:/ {print $2}' "$OUT/verity.txt")
[ -n "$ROOTHASH" ] && [ -n "$SALT" ] || { cli_error "Cannot read the veritysetup output in $OUT/verity.txt"; exit 1; }

# SCURO_VOLUME_DRIVER names a file holding the "driver" object of a GPU
# driver volume (images/gpu/build-driver.sh writes it).
DRIVER=""
if [ -n "${SCURO_VOLUME_DRIVER:-}" ]; then
  DRIVER=",
  \"driver\": $(cat "$SCURO_VOLUME_DRIVER")"
fi
cat > "$OUT/manifest.json" <<JSON
{
  "version": 1,
  "verity": { "data_blocks": $BLOCKS, "root_hash": "$ROOTHASH", "salt": "$SALT" }$DRIVER
}
JSON

KEY=${SCURO_IMAGE_KEY:-${XDG_CONFIG_HOME:-$HOME/.config}/scuro/image-signing.key}
# The result below names the signed volume. Errors still show.
"$SCURO" image sign -volume -key "$KEY" -name "$NAME" -dir "$OUT" >/dev/null
VSIZE=$(cli_size "$(stat -c %s "$RAW")")

if [ "$INSTALL" -eq 0 ]; then
  cli_ok "Built the volume $NAME"
  cli_rows Size "$VSIZE" "Root Hash" "$ROOTHASH" Directory "$OUT"
  exit 0
fi

VOLUMES=${DEST%/*}
sudo install -d -o root -g root -m 0755 "${VOLUMES%/*}" "$VOLUMES"
# The files take the volume's name together, because they only fit each other:
# a VM that starts meanwhile finds the old set or the new one.
STAGE=$(sudo mktemp -d "$VOLUMES/.$NAME.XXXXXXXX")
# The old files go only when the volume has its name again.
cleanup() {
  if [ -e "$STAGE.old" ] && [ ! -e "$DEST" ]; then sudo mv -T -- "$STAGE.old" "$DEST" || return 0; fi
  sudo rm -rf -- "$STAGE" "$STAGE.old"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
sudo install -o root -g root -m 0644 "$OUT/manifest.sig" "$OUT/manifest.json" "$RAW" "$STAGE"
sudo chmod 0755 "$STAGE"
if [ -n "${SCURO_VOLUME_DRIVER:-}" ]; then
  # An older installed driver may still be part of a machine's measured boot,
  # even when nobody is using it now, so it is never replaced. Some versions of
  # mv report a name that is taken as a failure, others do not.
  [ -d "$DEST" ] || sudo mv -T --no-clobber -- "$STAGE" "$DEST" || [ -d "$DEST" ] || {
    cli_error "Cannot install the driver volume $NAME"; exit 1; }
  if [ -d "$STAGE" ]; then
    if cmp -s "$STAGE/manifest.json" "$DEST/manifest.json" && cmp -s "$STAGE/volume.raw" "$DEST/volume.raw"; then
      # The same volume. A new signing key gives it another signature.
      cmp -s "$STAGE/manifest.sig" "$DEST/manifest.sig" || sudo mv -fT -- "$STAGE/manifest.sig" "$DEST/manifest.sig"
    else
      # The name stands for the same driver, kernel and Scuro files. Another
      # compiler or mkfs.erofs on this host gives them other bytes.
      rm -f "$RAW"
      cli_ok "Kept the installed driver volume $NAME"
      cli_rows Reason "The new build has different files, and an encrypted vault can need the installed ones"
      exit 0
    fi
  fi
else
  # The lock keeps two installs of one volume apart.
  # shellcheck disable=SC2016 # the inner shell expands its own arguments
  sudo flock "$VOLUMES" sh -c '
    if [ -e "$2" ]; then mv -T -- "$2" "$1.old" || exit 1; fi
    mv -T -- "$1" "$2" && exit 0
    if [ -e "$1.old" ]; then mv -T -- "$1.old" "$2"; fi
    exit 1' sh "$STAGE" "$DEST" || { cli_error "Cannot install the volume $NAME"; exit 1; }
fi
# The installed copy is the one in use; don't keep a second one on disk.
rm -f "$RAW"
cli_ok "Installed the volume $NAME"
cli_rows Size "$VSIZE" "Root Hash" "$ROOTHASH"
