# Upgrading

A new Scuro release brings new programs. The guest kernels, the images and the VMs on the host do not
change with them. `scuro upgrade` finds the ones that are older than the installed Scuro and replaces
them in the correct order.

## Upgrade a host

1. Upgrade Scuro itself with its [package](getting-started.md#quick-start-from-a-package) or its
   [installer](getting-started.md#quick-start-from-source). Stop the VMs first. `scuro upgrade` does not
   change the Scuro programs.
2. See what is out of date. Nothing changes yet:

   ```sh
   scuro upgrade -check
   ```

   ```
   COMPONENT     INSTALLED          AVAILABLE          ACTION
   CPU Kernel    6.18.60-scuro-cpu  6.18.71-scuro-cpu  Install from Package
   Image debian  Release 7          Release 8          Install from Package
   GPU Kernel    6.18.71-scuro-gpu  6.18.71-scuro-gpu  None
   GPU Driver    595.112.07         595.112.07         None
   VM web        -                  -                  Needs Restart

       CPU Kernel    The Scuro package has a newer release
       Image debian  The Scuro package has a newer release
       VM web        Uses an outdated debian image and CPU kernel

   Warning: 3 components are out of date
   ```

3. Start the upgrade. Scuro shows the same list and asks once:

   ```sh
   scuro upgrade
   ```

`scuro doctor` and the Doctor section of the dashboard also say when a component is out of date. They compare
only what is on the host and do not connect to kernel.org.

## What an upgrade does

| Component | What the upgrade does |
|---|---|
| CPU kernel | Installs the signed kernel from the Scuro package. Without one, builds the kernel from the kernel.org source and signs it with the local key |
| Images | Installs the signed image from the package. Without one, builds the image again from its build file in the Scuro folder |
| GPU kernel and driver | Builds them on the host, as `scuro gpu setup` does. Skipped on a host without a GPU kernel |
| VMs | Changes the encrypted vault of a stopped VM to open with the new kernel and image. With `-restart`, also restarts the running VMs that use old versions |

- **Kernels and images stay with their publisher.** The package replaces only a kernel or an image that the
  same key signed. What was built on the host is built again. Scuro only lists the images of other
  publishers, and `scuro image update USER@HOST NAME` gets them. It does not change imported disks.
- **An image is out of date** when it has another guest agent than the installed Scuro, or an older kernel
  than the selected one. An image build uses `images/NAME/spec.json` in the Scuro folder. Run the command in that
  folder, or give `-root FOLDER`. Options that were given to `scuro build` on the command line are used
  only if they were saved with `-save`.
- **A policy can hold an image back.** With `image.digests`, it allows only the builds that it names. Then the
  list prints the digest of the new build. Add it to the policy and apply the policy with `scuro policy apply NAME FILE`. When
  the VM has started on the new build, you can remove the old digest.
- **An imported container image** has no build file. Import its archive again with
  [`scuro import-oci`](import.md).
- **The GPU driver is out of date** when it does not fit the selected GPU kernel, when Scuro uses a newer version, or when
  Scuro adds newer files to its volume, such as the wipe tool. In the last case the list shows the same version twice.
- **The new GPU kernel is selected last**, after its driver volume is installed. GPU VMs can start at any time during
  the build.
- To upgrade only some components, use `-only kernel`, `-only images`, `-only gpu` or `-only machines`. You can
  give it more than once.
- Scuro checks the build tools, the signing keys and the free disk space before it asks.

## Running VMs

Scuro never stops a VM without `-restart`. A running VM keeps its old kernel and image. A VM without an
encrypted vault uses the new ones when it starts next.

```sh
scuro upgrade -restart
```

This stops each VM cleanly and starts it with the new versions. If a VM does not stop, Scuro does not power
it off: the upgrade ends there. After each start Scuro waits until the guest agent answers. If it does
not answer, the upgrade ends and the other VMs do not change.

## Encrypted vaults

An encrypted vault opens only with the kernel, image and settings that it was set up with. Before a VM can use
a new kernel or image, its vault must be changed to open with them. This is called a vault upgrade
([how it works](storage.md#upgrade-a-vault-for-a-new-image-or-settings)). The data in the vault stays the same.
`scuro upgrade` does this for each VM that is stopped, and with `-restart` also for each VM that runs.

Save backups before the vaults change:

```sh
scuro vault keygen -dir vault-backup-keys
mkdir backups
scuro upgrade -restart -backup-dir backups -recipient-file vault-backup-keys/recipient.pub
```

Each backup includes the image that opens it. Without a backup folder, Scuro asks if
it can continue without a backup. In a script, use `-no-backup`.

- **All vaults change before the first VM starts.** A VM that starts on a new image makes the host refuse older
  builds of that image. So with `-restart`, all VMs with a vault are off during this time. Their backups
  take most of this time.
- **A running VM with a vault holds its image back.** Without `-restart`, the image is not replaced
  while such a VM runs, because its vault could block its next start.
- **If the upgrade of one vault fails**, the vaults of the other stopped VMs are still upgraded. Then Scuro
  starts the VMs that it stopped again, with their old versions.
- A vault without a key needs no upgrade. This occurs when the first start of its VM failed. The vault gets its
  key at the next start.
- A vault without a saved VM is not upgraded. The list names it. This is a restored vault, or one whose VM was
  removed. Upgrade it with the policy of its VM, then make the VM again:
  `scuro vault upgrade -policy FILE NAME`, then
  `scuro create -start -reuse-vault -hostname NAME -from FILE -image IMAGE LABEL`.
- If the list says that the last upgrade of a vault is not finished, start the VM once, then stop it. Do this
  before its image is replaced. After that, use `scuro vault upgrade NAME`.

## After a failure

If the install of the package itself stopped, see
[A package install that did not finish](getting-started.md#a-package-install-that-did-not-finish).

Scuro stops at the first component that fails. If that is a vault, the vaults of the other stopped VMs are
still upgraded. Scuro lists the components that it upgraded, and those stay. Run the same command again to
continue. A second run compares the versions again, so it does not build or install a component that is
current. It also uses a kernel build that was finished but not selected.

After a power cut during the upgrade, `sudo scuro image recover` deletes the unfinished copy of an image.

### Go back to the previous versions

If a VM does not work with its new versions, read `scuro logs NAME` first. Then stop the VM and go back:

1. **Only the kernel or the driver changed**, or no VM has started on the new image yet: use
   `scuro start -recover NAME`. This starts the previous versions once.
2. **A VM has already started on the new image.** From then on the host refuses the older build, also for
   the other VMs. Allow it for this VM in a copy of its policy: in `image`, set `rollback_protection` to
   `off_insecure`. The saved policy of the VM stays as it is, and this start is for one time.

   ```sh
   scuro policy save web web-old.json
   nano web-old.json
   scuro start -recover -policy web-old.json web
   ```

3. **This VM itself has started completely on the new versions.** Then the vault has changed, and Scuro says
   `Web has no pending boot to recover from`. Use the backup from before the upgrade. Files that are newer than
   the backup are lost, so copy them out of the VM first. `scuro vault rm` deletes the vault of today:

   ```sh
   scuro policy save web web-old.json
   nano web-old.json
   scuro vault verify -identity vault-backup-keys/identity.key backups/web-DATE.scuro-vault
   scuro rm web
   scuro vault rm web
   scuro vault restore -identity vault-backup-keys/identity.key -image backups/web-DATE.scuro-vault.image web backups/web-DATE.scuro-vault
   scuro create -start -reuse-vault -hostname web -from web-old.json -image debian web
   ```

   Set `rollback_protection` in `web-old.json` as in step 2. Here the VM keeps this policy, so it also starts
   builds that have known faults. Upgrade it again when the new image works for it. `scuro rm` also removes the
   VM from its projects.

A VM without an encrypted vault always starts on the installed image. For an older build of an image that you
built, see [rollback protection](images.md#rollback-protection).

## Several users

Kernels and images are for the whole host. Each user upgrades their own VMs, with their own
`scuro upgrade`. `scuro upgrade` does not run as root. It asks for `sudo` for the same steps as `scuro
kernel install`, `scuro build` and `scuro gpu setup`.

## In scripts

`scuro upgrade -check` exits with status 0 when everything is up to date and with status 3 when a component is out of
date. `-json` prints the plan as one object ([fields](cli.md#using-scuro-in-scripts)). `-offline` does not ask kernel.org for newer
Linux versions. `scuro upgrade -y` asks no question. `sudo` can still ask for a password.

[When to rebuild](when-to-rebuild.md) · [Kernels](kernel.md) · [Images](images.md) · [Storage](storage.md)
