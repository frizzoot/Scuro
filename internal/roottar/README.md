# Completed root filesystems

`roottar.Prepare` accepts a completed tree from one export. It does not run
image programs or extract guest paths on the host. OCI imports still merge
layers and handle whiteouts in `internal/ociimport`. Both paths use the same
mount list and write the same PAX metadata for Scuro's files.

## Export contract

- Send an uncompressed tar or one gzip member. Return the producer and
  compressor errors separately. Stop both processes on cancellation or
  a write error and wait for both to exit. The context must have a deadline.
- Include both tar end blocks. Padding after them must consist of whole
  zero blocks. The host checks the gzip checksum and refuses extra members.
- Use relative UTF-8 names. One leading `./` and a directory's trailing
  slash are allowed. Supply each directory once. Entry order does not
  matter. The host adds missing mount points and control directories.
- Use regular files, directories, symlinks and hardlinks to regular files
  with identical ownership and mode. Absolute and relative symlink targets
  are stored as guest-only data and must be non-empty valid UTF-8 without
  control characters. No entry can have a symlink as its parent. The host
  never follows these links.
- Before export, remove device nodes, FIFOs, set-ID bits, sparse files
  and the host control files. The host rejects the entire export if these
  remain. It discards extended attributes and normalizes timestamps.
- Supply `var/lib/dpkg/status` as a regular file (and `usr/lib/os-release`
  or `etc/os-release` for distribution metadata). Native assembly requires
  a valid inventory. After capturing `usr/lib/scuro/inventory.json`, the
  host removes `var/lib/dpkg`, `var/lib/apt` and `var/cache/apt` from the
  output archive. The inventory records what the builder reported.
  Its digest does not establish the origin or contents of package files.

## Assembly

`imagebuild.Builder.AssembleExport` takes an installed guest agent and a
resolved native workload from the host. The caller must use trusted host
paths for these inputs, the kernel and the helper. The host checks the
program identity and matches the agent bytes to the inspected executable.
It supplies the workload, inventory and agent to the archive writer.
Only the host can sign or publish an image.

The initial implementation uses two unlinked files in a private directory.
The payload file permits arbitrary input order. The second file holds
the canonical archive. At their peak, both files need space. The default
limits allow up to 8 GiB of expanded input and 9 GiB of canonical output.
Compression has a separate 4 GiB input limit. The payload file closes
before filesystem creation. Budget space for the canonical archive and
the new image during assembly.

The caller owns the returned candidate directory. A failure removes the
candidate without removing an earlier image. The existing helper handles
installation. This internal path is not yet available through `scuro build`.

## Verification

Run `go test ./internal/roottar ./internal/ociimport ./internal/imagebuild`.
To test real EROFS output, set `SCURO_TEST_MKFS_EROFS` and
`SCURO_TEST_DUMP_EROFS` to the absolute paths of the two tools.
Set `SCURO_TEST_AGENT` to the absolute path of a guest agent from
`make build` to check its identity and bytes.
