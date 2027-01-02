#!/bin/sh
# Write the files in this directory again, with the code of v0.1.0-alpha.1 and
# made-up data. Usage: sh testdata/alpha1/make.sh
# The keys and signatures are random, so every run gives other files. There is
# no need to run this again: the point is that these files never change.
set -eu
cd "$(dirname "$0")"
HERE=$(pwd)
OUT=$HERE/files
TREE=$(mktemp -d)
trap 'cd "$HERE"; git worktree remove --force "$TREE/scuro"; rm -rf -- "$TREE"' EXIT
git worktree add --quiet --detach "$TREE/scuro" v0.1.0-alpha.1
cp -R make/. "$TREE/scuro/internal/"
rm -rf -- "$OUT"
cd "$TREE/scuro"
umask 022
SCURO_ALPHA1=$OUT CGO_ENABLED=0 go test -count=1 -run '^TestWriteAlpha1$' \
  ./internal/app ./internal/cli ./internal/daemon ./internal/dashboard ./internal/helper ./internal/kernelstore
