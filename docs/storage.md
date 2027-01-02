# Storage and your data

A VM can access its own disks. The host does not mount shared directories in the VM. The table describes storage for native guests. The VM policy determines which optional disks a guest receives.

| Disk | Purpose | Data lifetime |
|---|---|---|
| Root image | The signed, read-only system ([images](images.md)) | With the image |
| Scratch | Working space at `/scratch`, encrypted with a key that exists only in the VM's memory | Until the VM stops |
| Vault | A persistent encrypted disk at `/vault` | Until you delete it |
| Volumes | Signed, read-only data at `/models` or `/data` | With the volume file |

Imported VMs also have a disk of their own, described in [importing](import.md).

## Scratch disk

`resources.scratch_mib` in the policy gives the VM a scratch disk, mounted at `/scratch`
and writable by the workload. The host keeps it as a file that is deleted when the VM stops.
Deleting a file does not erase its blocks, so Scuro encrypts the disk inside the VM, and
this is on by default.

When the VM boots, before the workload starts, the guest agent creates a new random key,
sets up AES-256-XTS encryption over the disk, formats it and mounts it. The key exists only
in the guest's memory. It never touches the host disk, the root helper or the command line. When
the VM powers off, the key no longer exists, so nobody can decrypt the file on the host. If encryption cannot be set up (for example a kernel built without it), the
agent stops and the workload does not start. It never uses an unencrypted disk instead.

**Protects:** guest data left on the host disk after the VM is gone (free blocks, backups of
`/var/lib/scuro`, a stolen or recycled drive), and, while the VM runs, other host users who
can read the file.
**Does not protect:** against root on the host while the VM runs (root can read the VM's
memory, including the key), and it does not detect tampering: someone who can write the file
can corrupt blocks, though they cannot choose what the guest reads.

The cost is CPU time for scratch reads and writes. If the processor has AES
instructions, the disk is almost as fast as without encryption. Look in `scuro logs NAME` for the line `scratch: encrypted`, and in
`scuro ps` for the SCRATCH column (`encrypted`, `plain` in yellow, or `-`).

Turning it off is always labeled insecure:

| Scope | How | Effect |
|---|---|---|
| One VM | `"scratch_encryption": "off_insecure"` in `resources`, or `scuro build -insecure-plain-scratch` | That VM's scratch is plain text |
| One VM | `"scratch_encryption": "required"` | Encrypted even if the host has it off |
| Whole host | `scuro-helper -insecure-no-scratch-encryption` | Every scratch disk is plain unless a VM requires encryption. The root helper warns at start |

A VM with a scratch disk does not start if its kernel does not support this encryption. The error
message names the missing kernel options. In this case, build the image again with a current kernel.

Guests that have no `mkfs.ext4` (such as imported container images) get a plain ext4 file
system written by the guest agent itself. The vault is formatted the same way.

## Vaults

Some work needs data that remains after the VM stops, such as a database or a copy of a source
repository. Give the VM a **vault**:

```json
"resources": { "vcpus": 2, "memory_mib": 1024, "vault_mib": 2048 }
```

The guest sees it at `/vault`, and the workload can write to it. The data is there again the next
time a VM with that name starts. The vault is stored on the host, not in the policy or the image.

```sh
scuro storage ls           # your vaults and the disks of imported VMs, together
scuro vault ls             # your vaults: size, protection, in use or not
scuro vault show NAME      # details, usage, and the kernel and image that open it
scuro vault rm [-y] NAME   # remove the vault and its key permanently (VM must be stopped). Asks first
```

A vault can grow: raise `vault_mib` in the policy and start the VM again, and the vault and
its file system grow by that much. It cannot shrink, and its protection cannot change. A
vault belongs to the user who
created it and to root. Only these users can start a VM that uses it, list it, or remove it.

### Reuse a vault

Start the saved VM to use its vault again. You can change its CPU count, memory, and ordinary network rules while the measured boot stays the same. Changing the kernel, signed volumes, or a measured setting such as scratch encryption can require a vault upgrade.

Set `vault_mib` to zero to leave the vault on the host without mounting it. If you removed the VM definition,
use the same hostname, image, and measured boot settings. The image can have a name of its own:
`scuro vault show NAME` shows it in the **Image** row. Run
`scuro create -start -reuse-vault -hostname NAME -from FILE -image IMAGE LABEL` with the VM's
policy file, or in the dashboard's New VM form type that hostname in **Hostname** and set
**Reuse Vault** to **Yes**. The vault must
still exist: Scuro does not create an empty vault instead. `scuro policy save NAME FILE` saves the policy of a VM while its
definition still exists.
To use a different hostname or image name, create a new VM and copy files from the original VM
after its vault opens.

### How the key is protected

The guest agent encrypts the vault inside the guest. On first start, it creates a key and seals it to the virtual TPM.
The TPM releases the key when the boot measurement (PCR 14) matches the value that it recorded when it sealed the key.
The guest agent fills that measurement at every boot, before anything untrusted runs, with:

| Entry | What it covers |
|---|---|
| `vault-cmdline` | The whole kernel command line: the root hashes of the image and volumes, the kernel's hash, every Scuro switch. The policy router's key is left out, so a new daemon identity does not lock your data |
| `vault-agent-sha256` | The guest agent |
| `vault-workload-sha256` | What the VM runs (`workload.json`) |

So the TPM does not release the key if the kernel, the image, the guest agent, the workload or a
measured setting, such as scratch encryption, is different. The guest agent then logs `vault: LOCKED`,
the workload does not start and the data stays encrypted. For an existing vault, Scuro continues to use
the recorded kernel, image, settings and GPU driver. If one of them is missing, is not trusted, or
does not match the stored measurements, the VM cannot start.
`scuro build` warns when vaults use the installed image of the same name. A new image build
can make the host refuse older builds, even while a vault still needs an older one.

The disk header holds only the sealed key. Only the TPM of this VM can open it. The TPM's
state is kept next to the vault disk, root-owned and private whenever the VM is not running.
Deleting either file makes the data unavailable. `scuro vault rm` deletes both files.

Switches in the policy:

| Setting | Effect |
|---|---|
| `resources.vault_mib` | Gives the VM a vault of that many MiB (16 or more) |
| `vault_seal` left out | Sealed to the VM's TPM. Needs `swtpm` on the host, the secure channel on and `boot.tpm` enabled. If a requirement is missing, Scuro blocks startup and reports why. |
| `"vault_seal": "off_insecure"` | No encryption and no TPM: plain data on the host disk |

### Upgrade a vault for a new image or settings

An encrypted vault opens only with the kernel, image and settings that it was set up with.
`scuro vault upgrade NAME` changes the vault of a stopped, saved VM to open with the new ones. The data in the
vault stays the same. The new ones are the installed build of the same image name, the selected managed
kernel and driver, and the saved policy or the policy you supply with `-policy FILE`. The key stays inside the guest.
A vault without a saved VM, such as a restored one, needs `-policy FILE` with the policy of its VM.

```
Checking the new versions of web. The VM starts briefly without its workload
The vault of web opens only with the kernel, image and settings that it was set up with. Changed since then: image contents
The upgrade starts the previous image once, without its workload or network. The data in the vault stays the same.
Upgrade the vault of web to open with the new ones? [y/N]: y
Changing the vault of web to open with them. The VM starts briefly again
OK: Upgraded the vault of web
    Changes  image contents
    The next start uses the new versions. If it fails, try the previous ones: scuro start -recover web
```

1. **Plan.** The VM starts once with the new kernel, image and settings. A small extra disk tells the
   guest agent to report its vault measurements and to power off. The root helper compares the report
   with the values that it expects from the signed manifest. Nothing changes yet.
2. **Apply.** The VM starts once with the versions that open the vault now. The root helper kept this
   build for the vault. The guest agent opens the key and seals it a second time, for the new versions.
   It stores the second sealed key beside the first and powers off.
3. **Complete.** `scuro start NAME` starts exactly the versions that you approved, even if the default
   kernel of the host changes again. After the workload starts, the guest agent replaces the old sealed
   key with the new one. When the VM stops, the root helper records the new versions.

If the start with the new versions fails before the old key is replaced, stop the VM and run
`scuro start -recover NAME`. In the dashboard, open the vault under **Assets › Vaults** and
click **Start Previous Boot Once** in the bottom row or press `B`. For that start, Scuro uses the previous
policy, kernel and image. If the previous policy was not kept, use
`scuro start -recover -policy FILE NAME`. A normal start tries the new versions
again. After the old key is replaced, you can go back only with a backup from before the upgrade.
To prepare for this, stop the VM, make a backup with `scuro vault backup -with-image`, and keep the
policy, volumes and kernel that the VM used. The host must still trust the publisher of the old image.
If a VM has already started on a newer image, the host refuses the older build.
[Go back to the previous versions](upgrade.md#go-back-to-the-previous-versions) has the steps for this case.

During these two short starts, the workload does not run and the VM has no network. If a step fails,
the vault does not change. `scuro vault show NAME` has an `Upgrade` row while one is planned or
ready, and an `Upgrade Problem` row when a step failed.

- The new build must have the **same image name** and the signature of a trusted key. The signature
  approves the new build. The question only helps to prevent mistakes.
- The root helper measures the new versions itself. It does not accept these values from the daemon or
  the command line.
- The original build must still be on the host, with the volumes and settings the vault was
  made with.
- A copy of the vault, such as an old backup, still opens with the older versions. Only rollback
  protection prevents a start with them.

### Recover a missing boot record

The boot record tells Scuro which image and settings open the vault. The root helper saves it before the first start of the VM. After a failure of the host, the record of a vault can be missing.

Keep the vault disk and its virtual TPM state. Stop the VM and use:

```sh
scuro vault recover-boot -policy original.json -image debian NAME
```

Use the original policy and image. If a newer build of the image is installed, put the manifest digest of the original build in `image.digests` of the policy. If the policy names a kernel (`boot.kernel`) and the host now has a newer one, give the SHA-256 of the original kernel with `-kernel-sha256 HASH`.

Scuro tests the key with copies of the original TPM state and vault header. During this test, the VM has no access to the vault data. Scuro saves the record only if the key opens. The original image needs a guest agent that supports vault upgrades. If the check fails, keep the original files and restore a verified backup on a host with the matching boot files.

### What a vault does not do

- The host runs the TPM. A vault protects against a changed boot, a wrong instruction from
  the orchestrator, a stolen disk, a copied vault file (the key is not on the disk) and other
  VMs. It does **not** protect against root on the host, who can read the TPM state or the
  guest's memory. That needs confidential-computing hardware, which Scuro does not use yet.
- The encryption does not detect changed data or older data: someone who can write the file
  while the VM is off can damage blocks or replace them with older ones.
- If a VM is forced off, the file system can need a repair at the next start. ext4 does this
  automatically.

## Back up a vault

A backup copies the already encrypted disk and encrypts the matching virtual TPM state
separately. The large disk is not encrypted twice. Neither the disk alone nor TPM state from
another vault is enough to open it. Vaults must be stopped and encrypted. Make the backup before approving a boot upgrade. Finish any approved upgrade before making a new backup.

A backup is useful only if a replacement host can open it. Before you rely on one, know what the
replacement host needs:

- The backup file and the private recovery key (`identity.key`), kept apart from each other.
- The exact image build that opens the vault. `-with-image` saves it beside the backup.
- The image signing **public** key, installed on the replacement host before the restore.
- The VM's policy file and any signed data volumes. A backup does not hold them.
  `scuro policy save` writes the policy of a VM to a file.
- Free space for the full size of the vault, as `vault_mib` in the policy gives it.

Restore uses the original vault name and refuses an existing destination. Do not delete your only
working vault to test a backup: restore on a prepared replacement host instead.

**On the source host.** Generate a recovery key pair in a new directory. It holds a private
recovery key (`identity.key`) and a public recovery key (`recipient.pub`). Keep the private key
apart from your backups. A backup that was made with a public key can be restored only with its private key.

```sh
scuro vault keygen -dir vault-backup-keys
```

Stop the VM (`web` in this example), save its policy, back up its vault with the
image build, then verify the archive.

```sh
scuro stop web &&
scuro policy save web web.json &&
scuro vault backup -with-image -recipient-file vault-backup-keys/recipient.pub -o web.scuro-vault web &&
scuro vault verify -identity vault-backup-keys/identity.key web.scuro-vault
```

If the vault backup is saved but the image build is not, the command says so and exits with
status 1. The backup opens only with that build, so solve the problem and make a new backup.
Ctrl-C during the backup leaves no backup file.

For a script, `-json` prints what was saved, with the ID of the vault. `-id VAULT_ID` refuses the
backup when the vault of that name is another one, for example after a removal. `scuro vault ls -json`
has the IDs.

**On the replacement host.** Install Scuro and the image signing public key. Copy the backup, the
`.image` file, `web.json` and the private recovery key. Then restore, and read the name of
the image that opens the vault in the **Image** row:

```sh
scuro vault restore -identity vault-backup-keys/identity.key -image web.scuro-vault.image web web.scuro-vault &&
scuro vault show web
```

Start the VM with that image and the saved policy. Replace `IMAGE` with the name from the
**Image** row, such as `debian`:

```sh
scuro create -start -reuse-vault -hostname web -from ./web.json -image IMAGE Web
```

If the host has already used a newer build of the image, the start says so. Then run
`scuro vault upgrade -policy ./web.json web` first, and start the VM again.

Check a file that you know is in the vault.

The user of the VM keeps the name that it got on the first host. `scuro ssh` logs in with the name
of your account on this host. If the two names are different, add the original name:

```sh
scuro ssh -user ORIGINAL_USER web
```

The VM accepts the SSH keys that it got on the first host, because they are in the vault. On a
host with another key, `scuro ssh` ends with `Permission denied (publickey)`. Copy the key pair
of the first host to `~/.ssh`, or add the key of this host to the login user of the VM. Replace
`USER` with the name of that user. The policy needs `"host_exec": true` in `network`:

```sh
scuro exec web -- sh -c 'cat >> /home/USER/.ssh/authorized_keys' < ~/.ssh/id_ed25519.pub
```

The backup file must be new. Restore checks for free space first and takes the full size of the
vault disk on the host, as a new vault does. It never starts a VM, saves a VM definition, installs public
keys or changes rollback protection. Without the private recovery key, a backup cannot be restored.
Anyone who has both the backup and this key can open the vault.

**Save the image build with the backup.** A vault opens only with one exact image build. Without that
build, the backup has no use. `-with-image` saves the build beside the backup.
`scuro vault image NAME FILE` adds the build later to a vault that is already restored. Scuro
accepts the file only if this host trusts the key that signed it, and if it is exactly the build that
the vault needs. So install the signing **public** key on a replacement host first. If you
[replaced your signing key](images.md#replace-your-signing-key) after the backup, install the old
public key. If the host has never had this image, Scuro installs the build under its name. If the host
has another build of the image, Scuro keeps this one beside it, only for the vault.

Scuro keeps a private copy of an installed build that an encrypted vault on the host needs,
when that image is updated, signed again or removed. The update or removal stops if the copy
cannot be made. `scuro image recover` removes the copy when no vault needs it.

**Verify, then test.** `scuro vault verify` decrypts the TPM state and checks
every part of the archive, so it finds damage and files that do not belong together. It does not start the VM or open
the disk. Only a real restore and start shows that the vault opens, so test a restore before
you rely on a backup. Verification also does not prove who made an archive: restore only
backups from a source you trust. In the dashboard, go to **Assets › Vaults**. Click the
action in the bottom row or use `g` to generate keys, `b` to back up, `v` to verify or `r` to restore.

Scuro uses X-Wing, which combines X25519 with post-quantum ML-KEM-768,
to protect the TPM recovery data. Key generation, backup, and verification
show the public fingerprint of the recovery key. Compare the fingerprints
if you have several recovery keys. See [Vault recovery](secrets.md#vault-recovery).

A backup has the full size of the vault, even if the file of the vault uses less space on the host.
Scuro does not compress backups, and each backup is complete. Backups hold no credentials, router identities,
signing keys or VM memory, and no image unless `-with-image` saves the build beside them.

## Read-only volumes

A signed volume holds approved data, such as a model or dataset, that a VM mounts read-only at
`/models` or `/data` (`volumes` in the policy). Scuro checks the signature before the VM
starts, and the guest checks each block with dm-verity when it reads it.

```
sh images/build-volume.sh ...        # builds a volume from a directory
scuro image sign -volume -name NAME -dir DIR   # signs it with your key
```

## Choose a vault directory or relocate a vault

Scuro keeps vaults in `/var/lib/scuro/vaults`. Root can select another directory
for each VM. Use a local Linux file system, such as ext4, XFS
or Btrfs. Do not use a network share, a removable drive or a drive that a user
mounts. The directory and its parents must belong to root. None of them can be a
symbolic link, and only root can have write access. Other users must be able to
open them (for example, mode 0755). The root helper must be able to write there.
Keep the standard sandbox of QEMU and the TPM on.

For example, to allow a dedicated directory on a mounted drive, first check
`scuro ps` and stop all VMs, because the services restart. If the drive is
mounted at `/mnt/data`, do the following setup once. It writes a systemd
drop-in file that gives the root helper access only to the selected directory.
If a file with this name already exists, use another name. The host must mount
the drive at boot, before the root helper starts.

If the drive is not always connected, use a mount option such as `nofail` with a
device timeout, so that the host still starts without it. The `-` in
`ReadWritePaths=-` lets the root helper start when the directory is missing. If
an earlier drop-in file has `RequiresMountsFor` for this drive, remove that line.
Otherwise systemd does not start the helper without the drive.

```sh
(
    set -eu
    mountpoint -q /mnt/data
    sudo install -d -o root -g root -m 0755 /mnt/data/scuro-vaults
    sudo install -d -m 0755 /etc/systemd/system/scuro-helper.service.d
    sudo sh -C -c 'printf "%s\n" "[Unit]" "After=mnt-data.mount" "[Service]" "ReadWritePaths=-/mnt/data/scuro-vaults" > /etc/systemd/system/scuro-helper.service.d/60-vault-storage.conf'
    sudo systemctl daemon-reload
    sudo systemctl restart scuro-helper.service scuro.service
    scuro ps
)
```

If the vault directory is not a mount point itself, give the mount point of its
drive with `-mount`. This lets Scuro notice when the drive is missing. The mount
point must belong to another device than the directory above it, so a bind mount
from the same drive does not work. Use `-mount /` only to store vaults on the
root file system. The `default` destination takes no mount option.

Back up an existing encrypted vault before moving it. The VM must be
**stopped**, with no pending upgrade. First preview the move:

```sh
sudo scuro vault move -dry-run -mount /mnt/data demo /mnt/data/scuro-vaults
```

Check the source and the destination in the preview. When they are right,
move the vault and start the VM:

```sh
sudo scuro vault move -mount /mnt/data demo /mnt/data/scuro-vaults &&
scuro vault show demo &&
scuro start demo
```

The destination is `DIRECTORY/demo`. After the start, check a file in the VM
that you know. To move the vault back, stop the VM and use
`sudo scuro vault move demo default`. Scuro cannot move a vault whose directory is a
bind mount that you made yourself.

For a **new** VM, create the vault in that directory before the first start.
The vault belongs to the user who runs `sudo`. Use `-owner UID` for another
user. The policy of the VM must have the same name and the same `vault_mib`.

```sh
sudo scuro vault create -size 2048 -mount /mnt/data demo /mnt/data/scuro-vaults &&
scuro vault show demo &&
scuro create -start -reuse-vault -hostname demo -from demo.json -image debian Demo
```

The first start of the VM encrypts the new vault. A move copies the disk, the TPM
state and the boot record, and compares the checksums of the copies. Then Scuro
saves the new location and deletes the old files. The destination needs free
space for the full size of the vault, and the move reserves it. So a full drive
stops the move, and not the running VM later.

Scuro remembers the mount point and the ID of the vault. If the drive is missing
or has another vault, this VM does not start. Other VMs can start. In this case,
read the journal with `sudo journalctl -u scuro-helper`, connect the correct drive,
stop all VMs, and restart `scuro-helper.service` and `scuro.service`. Never
delete the file that Scuro left at the old location, and do not put another
vault at the new one.

If you close the terminal during a move, the root helper can continue it. Check
`scuro vault show NAME` and the journal of `scuro-helper`. If the host loses power
during a move, keep both copies and all hidden directories with the names
`.vault-move-*` and `.vault-location-*` until the vault opens and you have
checked it. A backup of a moved vault restores to the default directory. Move the
restored vault again if necessary. A restored vault gets a new ID.
