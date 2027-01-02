# Tools

| Directory | What it is |
|---|---|
| [release/](release/README.md) | Making a release: the archive, the packages, the signatures, the SBOM and the build stamp |
| `check/` | Checks on a real host: `hardware-check.sh` (a Debian VM from install to removal, and a GPU hand-over), `project-check.sh` (the project commands), `upgrade-check.sh` (the upgrade from an earlier release, with an encrypted vault and its backup) and `image-updates.py` (an image has the updates and security updates of its Debian snapshot) |
| [mac/](mac/README.md) | Tests that find out if a Mac can run the VMs of Scuro |

Run them from the top of the checkout, such as `sh tools/check/hardware-check.sh`.
