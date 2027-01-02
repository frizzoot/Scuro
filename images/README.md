# Images

One directory per image: `spec.json` (how to build it), `policy.json` (the policy
that comes with it), `workload.json` (what the VM runs) and `tree/` (files
copied in). `debian` is the default image. `base` and `workbench` are optional.

The parts that all images share:

| Directory | What it is |
|---|---|
| `mkosi/` | The package build for images without a `system` |
| `kernel/` | The guest kernel configurations and their build script |
| `gpu/` | The NVIDIA module build, the driver volume and the VRAM wipe program |
| `build-volume.sh` | Builds a signed read-only data volume |

The spec format and both spec shapes are in [docs/images.md](../docs/images.md#the-spec).
