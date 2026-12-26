#!/bin/sh
# Include the project and Go toolchain notices with each binary distribution.
set -eu
dest=${1:?expected a license directory}
repo=$(cd "$(dirname "$0")/../.." && pwd)
goroot=$(cd "$repo" && go env GOROOT)
install -d -m 0755 "$dest"
install -m 0644 "$repo/LICENSE.txt" "$dest/Scuro-LICENSE.txt"
install -m 0644 "$goroot/LICENSE" "$dest/Go-LICENSE.txt"
install -m 0644 "$goroot/PATENTS" "$dest/Go-PATENTS.txt"
