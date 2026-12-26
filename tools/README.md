# Tools

| Folder | What it is |
|---|---|
| [release/](release/README.md) | Making a release: the archive, the packages, the signatures, the SBOM and the build stamp |
| `check/` | Checks on a real host: `hardware-check.sh` (a Debian VM from install to removal, and a GPU hand-over) and `project-check.sh` (the project commands) |

Run them from the top of the checkout, such as `sh tools/check/hardware-check.sh`.
