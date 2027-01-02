#!/bin/sh
# Write the files in this directory again, with the code of v0.1.0-alpha.4 and
# made-up data. Usage: sh testdata/alpha4/make.sh
# The programs of ../alpha1 write the same data as there. The programs in make
# add what alpha 2 to alpha 4 write for the first time.
# The keys and signatures are random, so every run gives other files. There is
# no need to run this again: the point is that these files never change.
set -eu
cd "$(dirname "$0")"
HERE=$(pwd)
OUT=$HERE/files
TREE=$(mktemp -d)
trap 'cd "$HERE"; git worktree remove --force "$TREE/scuro"; rm -rf -- "$TREE"' EXIT
git worktree add --quiet --detach "$TREE/scuro" v0.1.0-alpha.4
cp -R ../alpha1/make/. make/. "$TREE/scuro/internal/"
# The backup of a vault takes one more argument since alpha 4.
sed -i 's/s.backupVault(z, "sealed", recipient)/s.backupVault(z, "sealed", vaultRecord(t, s, "sealed"), recipient)/' \
  "$TREE/scuro/internal/helper/write_alpha1_test.go"
rm -rf -- "$OUT"
cd "$TREE/scuro"
umask 022
for run in TestWriteAlpha1 TestWriteAlpha4; do
  SCURO_ALPHA1=$OUT CGO_ENABLED=0 go test -count=1 -run "^$run\$" \
    ./internal/app ./internal/cli ./internal/daemon ./internal/dashboard ./internal/helper ./internal/kernelstore ./internal/limits
done
