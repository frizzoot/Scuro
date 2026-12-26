# When to rebuild: policy, volume, image or kernel

A policy, data volume, image, and guest kernel serve different purposes. Use the table to select the component that you need to change.

After an upgrade of Scuro, `scuro upgrade -check` lists the kernels, images and VMs that are out of date, and
`scuro upgrade` replaces them in the correct order. See [Upgrading](upgrade.md).

| Layer | Holds | Cost of a change |
|---|---|---|
| Policy | CPU, memory, disks, GPU, network rules, secrets, volumes, `host_exec` | Apply the policy. Changes to boot settings require a VM restart. |
| Volume | Read-only data: models, datasets | Build and sign that volume only |
| Image | Root filesystem: packages, tools, the workload, the Scuro guest agent, NVIDIA user space | Build and sign the image. Allow several minutes. The command requests `sudo` access. |
| Kernel | The guest kernel and, for GPU, its signed NVIDIA modules | Build (longer), then build replacement images that should use it |

## What do you want to do?

| You want to | Do this | Build needed |
|---|---|---|
| Run another copy, or one with other limits or rules | `scuro clone VM LABEL` or a new policy file | None |
| Change a running VM's network rules | `scuro policy apply NAME FILE` | None |
| Turn host commands and copying on or off | Set `network.host_exec`, then `scuro policy apply NAME FILE` | None |
| Change resources, volume attachments or boot settings | Cleanly stop the VM, apply the updated policy with `scuro policy apply NAME FILE`, then `scuro start NAME` | None |
| Change credential references or local listen ports | `scuro policy apply NAME FILE` reports whether the VM must restart. | None |
| Change a credential's value | `scuro secret set NAME -type general`, `api_key` or `login`, matching the stored type | None |
| Change a model or dataset | Rebuild and sign the volume (`images/build-volume.sh`, which runs `scuro image sign -volume`) | Volume |
| Add, remove or update tools and packages | New or rebuilt image on the same kernel (`scuro build`) | Image |
| Change what the VM runs at start | New workload file in the spec | Image |
| Take guest security updates | New `snapshot` date in the spec | Image |
| Use a guest feature from a newer Scuro (the guest agent is part of the image) | `scuro upgrade` | Image |
| Change the NVIDIA driver version | Build the modules for the kernel. For managed Debian GPUs, build a driver volume and upgrade the vault. For embedded drivers, rebuild the GPU image. | Modules and a volume or image |
| Refresh a reviewed artifact’s signature and keep its release number | [Image signatures](images.md#signing-and-trust) and [kernel signatures](kernel.md#refresh-a-signature) | Signature only |
| Take a kernel security fix or a new LTS release | `scuro upgrade`. Or install a trusted signed kernel release (`scuro kernel install`), then build replacement images for the workloads being updated | Kernel and images |
| Need a kernel feature the hardened config lacks | Change the config fragment (see [kernels](https://github.com/frizzoot/Scuro/blob/main/docs/kernel.md)), rebuild | Kernel and images |
| Switch between the CPU and GPU kinds | Select `cpu` or `gpu` in the spec (install its signed release if missing) | Image |

Never needed for: more VMs, deleting, pausing, cloning, peers, firewall changes.

## Kernels

An installed image carries its own copy of its kernel, pinned by hash in the signed manifest. Building a new
kernel file does not change any installed image, and deleting a VM does not touch a kernel. A kernel file is
reused by every image whose spec names it, so new tools and new rules never need a new kernel.

Signed defaults live in the root-owned release store. Local source builds are custom and do not grant trust or replace that selection.

The kernels are minimal on purpose (no namespaces, cgroups, overlayfs, FUSE, IPv6, io_uring or BPF. The CPU
kernel has no modules). Ordinary user-space tools work. Tools that need those features do not, and the answer
is to run them in a deliberately chosen compatible environment. Importing an OCI image changes user space. The guest kernel still determines
which kernel features are available. Keep the hardened defaults unchanged.

Install a qualified signed kernel release for a kernel security fix or new LTS release. Build a custom kernel only for an explicitly chosen feature or publisher qualification.
Do not build a patched or custom kernel to fix a problem in a policy or an image: those layers are cheaper
and safer. A kernel built outside the repo's config fragments is the person's decision, never an AI agent's.

## Side effects to know before rebuilding

- A vault keeps its recorded kernel and driver. Publishing a new image can set a higher
  minimum image release and block its previous boot until you upgrade the vault.
  `scuro upgrade` does these steps for all VMs. For one VM, stop it and back up the vault before you rebuild. `scuro vault backup -with-image` also includes the
  compatible image build. Retain the original until an explicitly approved `scuro vault upgrade NAME`
  opens the vault under the replacement. Backup verification does not prove guest unlock.
  See [vaults](https://github.com/frizzoot/Scuro/blob/main/docs/storage.md#vaults).
- A running VM keeps its old image until it is restarted.
- A rebuilt kernel has a new hash. Newly built replacement images use that kernel. Installed images
  keep their embedded original kernel.
- A rebuilt GPU kernel makes a new module key. Build matching driver volumes before
  selecting it for managed machines, or rebuild the GPU images with embedded drivers.
- A new image release is signed with your image key and must be higher than the installed one (rollback
  protection).
