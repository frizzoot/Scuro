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
| Images | Installs the signed image from the package. Without one, builds the image again from its build file in the Scuro directory |
| GPU kernel and driver | Builds them on the host, as `scuro gpu setup` does. Skipped on a host without a GPU kernel |
| VMs | Changes the encrypted vault of a stopped VM to open with the new kernel and image. With `-restart`, also restarts the running VMs that use old versions |

- **Kernels and images stay with their publisher.** The package replaces only a kernel or an image that the
  same key signed. What was built on the host is built again. Scuro only lists the images of other
  publishers, and `scuro image update USER@HOST NAME` gets them. It does not change imported disks.
- **An image is out of date** when it has another guest agent than the installed Scuro, or an older kernel
  than the selected one. An image build uses `images/NAME/spec.json` in the Scuro directory. Run the command in that
  directory, or give `-root DIR`. Options that were given to `scuro build` on the command line are used
  only if they were saved with `-save`.
- **A policy can prevent the update of an image.** This occurs if `image.digests` in the policy does
  not list the new build. For an image from the Scuro package, the list shows the digest to add beside
  the old one. For an image that you build, the list suggests that you remove `image.digests`. The VM
  then accepts each build from a trusted publisher. To accept only exact builds, add the
  [manifest digest](images.md) of the new build instead. Stop the VM before you run
  `scuro policy apply NAME FILE`. Keep the old digest until the VM has started with the new build.
- **An image from the isolated builder**, such as Workbench, is listed, but this command does not build it. Use
  [`scuro upgrade -image NAME`](#image-rebuild). This is also the case in a Scuro directory that has a build file
  for the image, because that file can contain other packages.
- **An imported container image** has no build file. Import its archive again with
  [`scuro import-oci`](import.md).
- **The GPU driver is out of date** when it does not fit the selected GPU kernel, when Scuro uses a newer version, or when
  Scuro adds newer files to its volume, such as the wipe tool. In the last case the list shows the same version twice.
- **The new GPU kernel is selected last**, after its driver volume is installed. GPU VMs can start at any time during
  the build.
- To upgrade only some components, use `-only kernel`, `-only images`, `-only gpu` or `-only machines`. You can
  give it more than once.
- Scuro checks the build tools, the signing keys and the free disk space before it asks.

## Image rebuild

The [isolated builder](images.md#build-with-the-isolated-builder-vm) can build an image again from its
[saved recipe](images.md#the-saved-recipe-of-an-image). The new build has the same packages as before, with the
current kernel and guest agent. `scuro upgrade -check` lists the images for which this is possible.

```sh
scuro upgrade -image workbench
```

Scuro first displays a review of the new build: the recipe, the kernel, the guest agent, the archive date of the
packages, the signing key, the size of the builder VM, and the VMs that use this image. The build starts only after you
confirm it.

- **The packages stay the same** unless you add `-update-packages`. Each version of Scuro takes the Debian packages from
  an archive of a fixed date. If this date is newer than the date in the saved recipe, the option builds the image with
  the packages of the newer date. If you built the image from an unchanged recipe of Scuro, the option also uses the
  current version of that recipe. `scuro upgrade -check` does not report an image as out of date only because a newer
  archive date exists.
- **Some images need a comparison of their packages.** Scuro cannot prove how an image was built if it has no saved
  recipe, for example because it was built with v0.1.0-alpha.4 or earlier, or if the signature of the recipe is not
  valid. Scuro then proposes its own recipe with the same name and states the reason. If the saved recipe belongs to an
  earlier build that was replaced since, Scuro proposes this recipe. Compare the packages before you confirm. Scuro
  refuses `-y` for such an image.
- **A Scuro directory does not replace the recipe.** The command uses the recipe of the isolated builder in every
  directory, also in a source checkout with a build file for the image. To build the image from that file instead, name
  the directory: `scuro upgrade -image NAME -root DIR`. Scuro then prints a warning that the packages can change.
- **If Scuro cannot build the image again**, `scuro upgrade -check` states the reason, such as a missing program.
- **Scuro installs only what you reviewed.** If the image, its recipe, the kernel or the signing key changes after the
  review, Scuro stops and keeps the installed image. Before the new build replaces the old one, Scuro checks that both
  have the signature of the reviewed key.
- **A running VM keeps the earlier build until it restarts.** An encrypted vault needs its own upgrade: stop the VM,
  then run `scuro upgrade -only machines`. While a VM with such a vault runs, its image cannot be replaced.

### Rebuild review in other programs

Another program, such as Scuro Desktop, can display the review and then start the build:

```sh
scuro upgrade -check -json -image workbench
scuro upgrade -image workbench -review DIGEST -y
```

The first command changes nothing. In its JSON reply, the object `rebuild` of the image contains the review:

- `state` reports whether the build is possible: `rebuildable`, `needs_review` or `blocked`. `problems` lists the reasons
  for the last two.
- `changes` compares the new build with the installed one. It has `kernel` (`installed`, `new` and `changes`),
  `agent_changes`, `debian`, `packages`, and `builder` with the size of the builder VM and the hosts that it can read
  from. If `packages_known` is true, Scuro knows from the saved recipe which packages were requested for the installed
  build, and `added` and `removed` list the difference.
- `used_by` lists the VMs of this user that use the image.
- `review` is a digest of the installed build, all inputs of the new build, and `state` with its reasons. If one of these
  changes, the digest changes too.

The second command builds the image only if the digest is still the same, so nothing can change between the review and
the build. With `-review` and `-y`, Scuro asks for no confirmation, even for an image that needs a review. A program must
therefore show the review to a person, and use the digest only after this person has agreed. To use `-update-packages`,
add it to both commands.

## Running VMs

Scuro never stops a VM without `-restart`. A running VM keeps its old kernel and image. A VM without an
encrypted vault uses the new ones when it starts next.

```sh
scuro upgrade -restart
```

Scuro requests a clean shutdown and never forces a VM off during an upgrade.
If a VM does not stop, Scuro does not stop the other running VMs. It still upgrades
the vaults of the VMs that are already stopped. Then it starts the VMs that it
stopped. After each start, Scuro waits until the guest agent answers.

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

Each backup includes the image that opens it. Without a backup directory, Scuro asks if
it can continue without a backup. In a script, use `-no-backup`.

A backup does not include the policy of the VM. Save it too, for example
`scuro policy save web backups/web-before.json`. You need this file to
[return to a backup](#return-to-a-backup).

- **All vaults change before the first VM starts.** A VM that starts on a new image makes the host refuse older
  builds of that image. So with `-restart`, all VMs with a vault are off during this time. Their backups
  take most of this time.
- **A running VM with a vault delays the update of its image.** Without `-restart`, the image is not replaced
  while such a VM runs, because its vault could block its next start.
- **If the upgrade of one vault fails**, the vaults of the other stopped VMs are still upgraded. Then Scuro
  tries to restart the VMs it stopped.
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

After a power failure during the upgrade, run `sudo scuro image recover`. It deletes the unfinished copy of an image.
If it is not sure about a file, it keeps the file. If it names an image, see
[recover and reconcile](images.md#see-and-clean-up-images) before you continue.

### Go back to the previous versions

This section is about the image and the kernel of a VM. An older version of the Scuro programs can refuse files of a newer
one. See [Newer and older versions](compatibility.md#newer-and-older-versions).

If a VM does not work with its new versions, read `scuro logs NAME` first. Then stop the VM and try the previous
versions once. In these examples the VM is `web`:

```sh
scuro stop web
scuro start -recover web
```

This works only while the vault still has its previous key. The answer of Scuro shows how to continue:

| Answer | What to do |
|---|---|
| The VM starts | It runs the previous versions this time. Its data is the same |
| `sealed to release N ..., older than release M already used on this host` | A VM has started on the newer image, and the host refuses the older build. See [Allow the older image once](#allow-the-older-image-once) |
| `the policy of web does not allow this image` | `image.digests` in the policy does not list the older build. Add the digest from the message to a copy of the policy, and start with `-policy` as in the next section. Rollback protection has nothing to do with this message |
| `no pending boot to recover from`, or `the previous key for web is unavailable` | The VM has started completely on the new versions, and its vault opens only with them. This can also occur when only the kernel changed. Stay on the new versions, or see [Return to a backup](#return-to-a-backup) |

#### Allow the older image once

Use this only for the answer about the older release. The older build can have known faults. Save the policy to a new
file, and in `image` set `rollback_protection` to `off_insecure`:

```sh
scuro policy save web web-once.json &&
nano web-once.json
```

If Scuro says that `web-once.json` already exists, the editor does not open. Use a new file name, because the old file
can have an old policy. Check the file, then start the VM:

```sh
scuro policy check web-once.json
```

```sh
scuro start -recover -policy web-once.json web
```

The saved policy of the VM does not change, so its next normal start is protected again.

#### Return to a backup

A backup from before the upgrade has the old files of the VM. Files that are newer are only in the current vault, and
a restore on the same host replaces that vault. So do these steps in order, one block at a time, and stop at the first
one that fails. The current vault does not change before step 3.

Some answers in these steps name `scuro vault upgrade`. Do not run it here: it changes the vault to the newer build.

**1. Save the current state.** Copy the newer files out of the VM. If it runs, stop it with `scuro stop web`. Then save
its policy and make a backup of the current vault:

```sh
scuro policy save web web-today.json &&
scuro vault backup -with-image -recipient-file vault-backup-keys/recipient.pub -o web-today.scuro-vault web &&
scuro vault verify -identity vault-backup-keys/identity.key web-today.scuro-vault
```

These steps use two policies. Do not change either file. If a step needs a different policy, change a copy:

| File | What it is | Used for |
|---|---|---|
| `web-today.json` | The current policy | The current vault |
| `web-before.json` | The policy that the VM had at the time of the old backup | The old backup |

If you saved the old policy before the upgrade, use that file as `web-before.json`. Only if the policy did not change
since then, copy the current policy: `cp web-today.json web-before.json`. If it changed and you have no copy, undo the
changes in a copy of `web-today.json`. Step 2 shows if the result is correct.

**2. Test the old backup.** `scuro vault verify` finds damage, but only a real start shows that the backup
opens. So start the old backup on another host, with its original build. Use a host that has never installed or
started a newer build of this image, and that has no vault or VM with the name `web`. On a fresh recovery host, install
the Scuro version used before the upgrade. A newer package may install a Debian image that prevents the older backup from
starting under rollback protection. The host needs:

- the public key that signed the image, and the volumes of the VM
- the backup from before the upgrade and its `.image` file
- the recovery key `identity.key`
- `web-before.json`
- for a Debian machine, the private SSH key of the first host, because the machine accepts only the keys that it got
  there. Without that key, set `network.host_exec` to `true` in a copy of `web-before.json`, start the VM with the copy,
  and [add the public key of this host](debian.md#the-account) with `scuro exec`
- only if `web-before.json` has `kernel` in its `boot` section: the kernel that the VM used then. The backup does not
  include it. See [the kernel of an old backup](#the-kernel-of-an-old-backup)

On that host, restore the backup:

```sh
scuro vault restore -identity vault-backup-keys/identity.key -image backups/web-DATE.scuro-vault.image web backups/web-DATE.scuro-vault &&
scuro vault show web
```

The row **Image** has the name of the image. Replace `IMAGE` with this name, and start the VM:

```sh
scuro create -start -reuse-vault -hostname web -from web-before.json -image IMAGE web
```

Then read a file in the VM that you know. Do not do step 3, and keep the current vault, in these cases:

- The host refuses the build, or the VM does not start or does not open its vault. Do not upgrade the restored vault to
  correct this, because the test is then for other versions.
- You have no other host for this test.

**3. Replace the vault.** You can also change nothing here and use the VM on the other host. To replace the vault
here, continue only if step 1 ended without an error and you read the known file in step 2.

First make sure that you are on the correct host, and find the current vault:

```sh
scuro vault ls -json
```

Write down the `id` of the vault with the `name` `web`. Stop if it has no `id`. Then remove the VM. Its vault stays:

```sh
scuro rm web
```

Continue only after `OK: Removed the saved VM web and its policy`. After `Nothing was removed` or an error, stop. Now look
at the vaults again:

```sh
scuro vault ls -json
```

The vault `web` must still be there with the same `id`. If it is not, stop. Then remove it. Replace `ID` with this `id`:

```sh
scuro vault rm -id ID web
```

With `-id`, Scuro removes nothing if the vault is a different one. Continue only after `OK: Removed the vault of web`. Then
restore the old backup:

```sh
scuro vault restore -identity vault-backup-keys/identity.key -image backups/web-DATE.scuro-vault.image web backups/web-DATE.scuro-vault &&
scuro vault show web
```

Start the VM with the name in the row **Image** and the policy that worked in step 2. If that is a copy with another
name, use the copy here and in the rest of this step:

```sh
scuro create -start -reuse-vault -hostname web -from web-before.json -image IMAGE web
```

If the answer is `sealed to release N ..., older than release M already used on this host`, no VM was made. Only then,
allow older builds in a copy of the policy. In `image`, set `rollback_protection` to `off_insecure`, and change nothing
else:

```sh
test ! -e web-older.json &&
cp web-before.json web-older.json &&
nano web-older.json
```

If the editor does not open, the file already exists. Use a new file name. Then start the VM with the copy:

```sh
scuro create -start -reuse-vault -hostname web -from web-older.json -image IMAGE web
```

If the answer is `the policy of web does not allow this image`, add the digest from the message to `image.digests`
in the copy in the same way. Do this in step 2 too, if you see this answer there.

After that:

- `scuro rm` removed the VM from its projects, and showed their names. Add it again with `scuro project add PROJECT web`.
- With `off_insecure`, the VM also starts builds with known faults. When a new image works for it, upgrade it again.
  Then stop it and apply the old policy again with `scuro policy apply web web-before.json`.

#### The kernel of an old backup

A policy with `"kernel": "cpu"` or `"kernel": "gpu"` in `boot` starts the kernel that the host has selected, not the
kernel in the image. The vault opens only with exactly the same kernel, so a newer one of the same kind does not work.
Scuro keeps the earlier kernels on the host. Find the one of the backup by its checksum, on the host that made the
backup:

```sh
sum=$(scuro vault verify -identity vault-backup-keys/identity.key backups/web-DATE.scuro-vault |
  grep -o 'scuro.kernel_sha256=[0-9a-f]*' | cut -d= -f2) &&
grep -l "\"kernel_sha256\": *\"$sum\"" /var/lib/scuro/kernels/*/generations/*/manifest.json
```

If it shows no file, this host does not have the kernel, and the old backup cannot start there. Otherwise, replace
`DIR` with the directory of that file, and pack the kernel:

```sh
tar -C DIR -cf old-kernel.tar manifest.json manifest.sig vmlinuz config
```

For a GPU kernel, include `module-signing.x509` after `config` in the same command.

Copy `old-kernel.tar` to the other host. That host must trust the publisher of the kernel, with its public key in
`/etc/scuro/kernel-keys` ([how to add it](kernel.md#use-a-kernel-from-another-machine)). Check the kernel there, with
`gpu` for a GPU kernel:

```sh
scuro kernel install -dry-run cpu old-kernel.tar
```

If the version and the publisher are correct, select it:

```sh
sudo scuro kernel install cpu old-kernel.tar
```

A host that already has a newer kernel of this publisher refuses the old one. Use another host for the test. A VM with
a GPU also needs the driver volume that it used then.

On the original host you do not install the kernel again. Scuro finds it by its checksum.

#### If a step of the replacement fails

You still have the current state in `web-today.scuro-vault`. Remove nothing before you know what is there:

```sh
scuro ps -a
```

```sh
scuro vault ls -json
```

| The vault `web` | What it is | What to do |
|---|---|---|
| Has the `id` that you wrote down | The current vault. It was not removed | Keep it. If the VM is not in the list, make it again with the `scuro create` command above, but with `web-today.json` |
| Is not in the list | The current vault is removed, and the restore made nothing | Correct the cause and restore again. There is nothing to remove |
| Has a different `id` | The restored old vault. If only its image failed, the vault is complete | Correct the cause. Then add the image with `scuro vault image web backups/web-DATE.scuro-vault.image`, and continue with `scuro create` |

To return to the current state when the restored vault is there, write down its new `id`. If `scuro ps -a` shows the VM
`web`, stop it and remove it with `scuro rm web`. Remove the restored vault with `scuro vault rm -id ID web` and the new
`id`, and wait for its `OK`. Then restore `web-today.scuro-vault` with `web-today.scuro-vault.image`, and make the VM
with `web-today.json`.

#### A VM without an encrypted vault

It always starts on the installed image. For an older build of an image that you
built, see [rollback protection](images.md#rollback-protection).

## Several users

Kernels and images are for the whole host. Each user upgrades their own VMs, with their own
`scuro upgrade`. `scuro upgrade` does not run as root. It asks for `sudo` for the same steps as `scuro
kernel install`, `scuro build` and `scuro gpu setup`.

## In scripts

`scuro upgrade -check` exits with status 0 when no component is out of date and
status 3 when a component is out of date. Scuro cannot compare some components, such as an imported disk or an
image with an unreadable manifest. The list shows them as **Not Compared**, and they do not change the exit status.
With `-image`, the result is about one image only. If Scuro cannot compare that image, the command reports an error
and exits with status 1. Use `scuro upgrade -check -json` for
the [plan as one object](cli.md#using-scuro-in-scripts). `-json` requires `-check`.
`-offline` skips the kernel.org version check. With `-image`, it also refuses to build an image,
because a build downloads packages. `scuro upgrade -y` skips Scuro's confirmation prompt. `sudo` can
still ask for a password.

[When to rebuild](when-to-rebuild.md) · [Kernels](kernel.md) · [Images](images.md) · [Storage](storage.md)
