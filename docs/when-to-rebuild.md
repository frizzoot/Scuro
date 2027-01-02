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
| Change credential references or local listen ports | `scuro policy apply NAME FILE` reports whether the VM must restart | None |
| Change a credential's value | `scuro secret set NAME -type TYPE` with the stored type (`general`, `api_key` or `login`) | None |
| Change a model or dataset | Rebuild and sign the volume (`images/build-volume.sh`, which runs `scuro image sign -volume`) | Volume |
| Add, remove or update tools and packages | New or rebuilt image on the same kernel (`scuro build`) | Image |
| Change what the VM runs at start | New workload file in the spec | Image |
| Take guest security updates | New `snapshot` date in the spec | Image |
| Use a guest feature from a newer Scuro (the guest agent is part of the image) | `scuro upgrade` | Image |
| Change the NVIDIA driver version | For the Debian machine, run `scuro gpu setup -driver VERSION` and upgrade the vault. For a GPU image with its own driver, build the image again | Modules and a volume or image |
| Sign an image or kernel again with a new key and keep its release number | [Image signatures](images.md#signing-and-trust) and [kernel signatures](kernel.md#refresh-a-signature) | Signature only |
| Take a kernel security fix or a new LTS release | `scuro upgrade`. Or install a trusted signed kernel release (`scuro kernel install`), then build replacement images for the workloads being updated | Kernel and images |
| Need a kernel feature the hardened config lacks | Change the config fragment (see [kernels](kernel.md)), rebuild | Kernel and images |
| Switch between the CPU and GPU kinds | Select `cpu` or `gpu` in the spec (install its signed release if missing) | Image |

Never needed for: more VMs, deleting, pausing, cloning, peers, firewall changes.

## Kernels

An installed image carries its own copy of its kernel, pinned by hash in the signed manifest. Building a new
kernel file does not change any installed image, and deleting a VM does not touch a kernel. A kernel file is
reused by every image whose spec names it, so new tools and new rules never need a new kernel.

The signed kernels are in a directory that belongs to root. A kernel that you only build is not trusted and not selected
before you install it.

The kernels are minimal on purpose (no namespaces, cgroups, overlayfs, FUSE, IPv6, io_uring or BPF. The CPU
kernel has no modules). Ordinary user-space tools work. Tools that need those features do not, so
run them in another environment, such as an imported VM with its own kernel. Importing an OCI image changes user space. The guest kernel still determines
which kernel features are available.

For a kernel security fix or a new Linux release, install a tested, signed kernel. Build your own kernel only if you need
a kernel feature that it does not have. Do not change the kernel to correct a problem in a policy or an image. A change
of the policy or the image is faster and safer.

## Side effects to know before rebuilding

- An encrypted vault opens only with its recorded kernel, image and driver. After a new image has started on the host,
  the host can refuse the older build, and the VM does not start until you upgrade its vault.
  `scuro upgrade` does these steps for all VMs. For one VM, stop it, and make a backup with
  `scuro vault backup -with-image` before you build the image again. Then run `scuro vault upgrade NAME`. Keep the backup
  until the VM has started with the new image. See [vaults](storage.md#vaults).
- A running VM keeps its old image until it is restarted.
- A rebuilt kernel has a new hash. Newly built replacement images use that kernel. Installed images
  keep their original kernel.
- Each GPU kernel build has its own key for the kernel modules. So build new driver volumes before you select the new
  kernel, or build the GPU images with their own driver again. `scuro gpu setup` does this in the correct order.
- A new image release is signed with your image key and must be higher than the installed one (rollback
  protection).
