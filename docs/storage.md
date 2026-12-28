# Storage and your data

A VM can access its own disks. The host does not mount shared folders in the VM. The table describes storage for native guests. The VM policy determines which optional disks a guest receives.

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

When the VM boots, before the workload starts, the guest agent draws a fresh random key,
sets up AES-256-XTS encryption over the disk, formats it and mounts it. The key exists only
in the guest's memory. It never touches the host disk, the root helper or the command line. When
the VM powers off, the key is gone, and the file on the host is ciphertext under a key
nobody has. If encryption cannot be set up (for example a kernel built without it), the
agent stops and the workload does not start. It never falls back to plain text.

**Protects:** guest data left on the host disk after the VM is gone (free blocks, backups of
`/var/lib/scuro`, a stolen or recycled drive), and, while the VM runs, other host users who
can read the file.
**Does not protect:** against root on the host while the VM runs (root can read the VM's
memory, including the key), and it does not detect tampering: someone who can write the file
can corrupt blocks, though they cannot choose what the guest reads.

The cost is CPU time for scratch reads and writes. With AES instructions the disk speed
stays near native. Look in `scuro logs NAME` for the line `scratch: encrypted`, and in
`scuro ps` for the SCRATCH column (`encrypted`, `plain` in yellow, or `-`).

Turning it off is always labeled insecure:

| Scope | How | Effect |
|---|---|---|
| One VM | `"scratch_encryption": "off_insecure"` in `resources`, or `scuro build -insecure-plain-scratch` | That VM's scratch is plain text |
| One VM | `"scratch_encryption": "required"` | Encrypted even if the host has it off |
| Whole host | `scuro-helper -insecure-no-scratch-encryption` | Every scratch disk is plain unless a VM requires encryption. The root helper warns at start |

Images and kernels from before this feature need a rebuild to get it. A VM with a scratch
disk on an old kernel refuses to start and names the missing options.

Guests that have no `mkfs.ext4` (such as imported container images) get a plain ext4 file
system written by the guest agent itself. The vault is formatted the same way.

## Vaults

Some work needs data that stays: a model's fine-tuning, a database, a project checkout. Give
the VM a **vault**:

```json
"resources": { "vcpus": 2, "memory_mib": 1024, "vault_mib": 2048 }
```

It appears in the guest at `/vault`, writable by the workload, and is still there the next
time a VM of that name starts. It is stored on the host, not in the policy or the image.

```
scuro storage ls           # your vaults and the disks of imported VMs, together
scuro vault ls          # your vaults: size, protection, in use or not
scuro vault show NAME   # details, usage and the boot it is sealed to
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
still be there: Scuro never makes an empty one in its place. `scuro policy save NAME FILE` saves the policy of a VM while its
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

So a different kernel, a different image, a switched setting such as plain scratch, a
different agent or a different workload gets no key. The guest agent logs `vault: LOCKED`, the
workload does not start and the data stays encrypted. Scuro keeps the recorded boot for an
existing vault, including its managed kernel and automatic GPU driver. If a required artifact
is missing, untrusted, or inconsistent with the stored measurements, the VM cannot start.
`scuro build` warns when vaults use the installed image of the same name. Publishing an image
can raise the minimum allowed image release even while a vault still needs its earlier build.

The disk header holds only the sealed key, which is useless without this very TPM. The TPM's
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

1. **Plan.** The new boot starts once with a small extra disk that tells its guest agent to report
   its vault measurements and power off. The root helper checks the report against the boot
   it composed from the signed manifest. Nothing changes yet.
2. **Apply.** The boot the vault is sealed to starts once, from the build the root helper kept for
   it. Its guest agent opens the key, seals it also to the planned value, stores that second sealed
   key beside the first and powers off.
3. **Complete.** `scuro start NAME` tries the exact boot you approved, even if the host
   default changes again. Newly built images commit the second key after the guest agent starts
   the workload. When the VM stops, the root helper records the new boot.

If the new boot fails before its key is committed, stop the VM and run
`scuro start -recover NAME`. In the dashboard, open the vault under **Assets › Vaults** and
click **Start Previous Boot Once** in the bottom row or press `B`. Scuro uses the previous policy and
measured artifacts for that boot. If the previous policy was not kept, use
`scuro start -recover -policy FILE NAME`. An ordinary start tries the approved update
again. When the new key has been committed, recovery uses a pre-upgrade backup.
Make a stopped backup with `scuro vault backup -with-image` and keep the matching policy,
volumes and managed kernel. Recovery checks current publisher trust and the image release
floor. When a VM has already started on a newer image, that floor refuses the previous build.
[Go back to the previous versions](upgrade.md#go-back-to-the-previous-versions) has the steps for this case.

Neither maintenance boot runs the workload or gets a network route, and a failed step leaves
the vault as it was. `scuro vault show NAME` has an `Upgrade` row while one is planned or
ready, and an `Upgrade Problem` row when a step failed.

- Only to a build of the **same image name** signed by a trusted key. That signature approves
  the new build. The question is there to guard against mistakes.
- The target is worked out by the root helper from a boot it started itself, never from the
  daemon or the command line.
- The original build must still be on the host, with the volumes and settings the vault was
  made with.
- An older sealed key stays valid for the older boot wherever a copy exists (an old backup).
  Rollback protection is what refuses that boot.

### Recover a missing boot record

The boot record tells Scuro which image and settings unlock the vault. The helper saves it before the first boot. A host failure can leave a sealed vault without that record.

Keep the vault disk and its virtual TPM state. Stop the VM and use:

```sh
scuro vault recover-boot -policy original.json -image debian NAME
```

Use the original policy and image. If you need a retained image build, put its exact manifest digest in the policy's image digest list. If the policy uses a managed kernel and the selected kernel has changed, pass its retained SHA-256 with `-kernel-sha256 HASH`.

Scuro tests the key with copies of the original TPM state and vault header. This maintenance boot has no access to the vault data. It saves a record after the guest proves that the key opens. The original image needs a guest agent that supports vault upgrades. If the check fails, keep the original files and restore a verified backup on a host with the matching boot files.

### What a vault does not do

- The host runs the TPM. A vault protects against a changed boot, a wrong instruction from
  the orchestrator, a stolen disk, a copied vault file (the key is not on the disk) and other
  VMs. It does **not** protect against root on the host, who can read the TPM state or the
  guest's memory. That needs confidential-computing hardware, which Scuro does not use yet.
- The encryption does not detect tampering or rolled-back data: someone who can write the file
  while the VM is off can corrupt or replace blocks.
- A VM that is killed rather than stopped may need a journal replay at the next mount. ext4
  does that on its own.

## Back up a vault

A backup copies the already encrypted disk and encrypts the matching virtual TPM state
separately. The large disk is not encrypted twice. Neither the disk alone nor TPM state from
another vault is enough to open it. Vaults must be stopped and encrypted. Make the backup before approving a boot upgrade. Finish any approved upgrade before making a new backup.

A backup is useful only if a replacement host can open it. Before you rely on one, know what the
replacement host needs:

- The backup file and the private recovery key (`identity.key`), kept apart from each other.
- The exact image build that the vault is sealed to. `-with-image` saves it beside the backup.
- The image signing **public** key, installed on the replacement host before the restore.
- The VM's policy file and any signed data volumes. A backup does not hold them.
  `scuro policy save` writes the policy of a VM to a file.
- Free space for the full logical vault size.

Restore uses the original vault name and refuses an existing destination. Do not delete your only
working vault to test a backup: restore on a prepared replacement host instead.

**On the source host.** Generate a recovery key pair in a new directory. It holds a private
recovery key (`identity.key`) and a public recovery key (`recipient.pub`). Keep the private key
apart from your backups. The public key decides which private key can recover a backup.

```
scuro vault keygen -dir vault-backup-keys
```

In this example, `project` is the VM name. `project.json` holds its policy. The separate
[project file](projects.md) named `scuro.json` cannot restore a vault.

Then stop the VM, save its policy, back up the vault with its image build, and verify the
archive:

```
scuro stop project &&
scuro policy save project project.json &&
scuro vault backup -with-image -recipient-file vault-backup-keys/recipient.pub -o project.scuro-vault project &&
scuro vault verify -identity vault-backup-keys/identity.key project.scuro-vault
```

If the vault backup is saved but the image build is not, the command says so and exits with
status 1. The backup opens only with that build, so solve the problem and make a new backup.
Ctrl-C during the backup leaves no backup file.

For a script, `-json` prints what was saved, with the ID of the vault. `-id VAULT_ID` refuses the
backup when the vault of that name is another one, for example after a removal. `scuro vault ls -json`
has the IDs.

**On the replacement host.** Install Scuro and the image signing public key. Copy the backup, the
`.image` file, `project.json` and the private recovery key. Then restore, and read the name of
the image that the vault is sealed to in the **Image** row:

```
scuro vault restore -identity vault-backup-keys/identity.key -image project.scuro-vault.image project project.scuro-vault &&
scuro vault show project
```

Start the VM with that image and the saved policy. Replace `IMAGE` with the name from the
**Image** row, such as `debian`:

```
scuro create -start -reuse-vault -hostname project -from ./project.json -image IMAGE Project
```

If the host has already used a newer build of the image, the start says so. Then run
`scuro vault upgrade -policy ./project.json project` first, and start the VM again.

Check a file that you know is in the vault.

The backup file must be new. Restore checks for free space first and takes the full size of the
vault disk on the host, as a new vault does. It never starts a VM, saves a VM definition, installs trust
keys or lowers rollback numbers. Losing the backup identity makes the TPM package unreadable, and
anyone who has both the backup and its identity has the unlocking material.

**Carry the image build.** A vault opens only under the exact image build it is sealed to, so
a backup is useless once that build is gone. `-with-image` saves the build beside it.
`scuro vault image NAME FILE` does the same later for a vault that is already restored. The
file is accepted only when its signature verifies under an image key this host already
trusts and its manifest is exactly the one the vault records, so a replacement host needs the
signing **public** key installed first. It is installed under its name if the host has never
had that image, left alone if it is already installed, and otherwise kept beside the
installed build for the vault's recorded boot and for `scuro vault upgrade`.

Scuro keeps a private copy of an installed build that an encrypted vault on the host needs,
when that image is updated, signed again or removed. The update or removal stops if the copy
cannot be made. `scuro image recover` removes the copy when no vault needs it.

**Verify, then test.** `scuro vault verify` decrypts the small unlocking package and checks
every part of the archive, so it catches damage and mix-ups. It does not boot the VM or mount
the disk. Only a real restore, start and mount shows that it unlocks, so test a restore before
you rely on a backup. Verification also does not prove who made an archive: restore only
backups from a source you trust. In the dashboard, go to **Assets › Vaults**. Click the
action in the bottom row or use `g` to generate keys, `b` to back up, `v` to verify or `r` to restore.

Scuro uses X-Wing, which combines X25519 with post-quantum ML-KEM-768,
to protect the TPM recovery data. Key generation, backup, and verification
show the public fingerprint of the recovery key. Compare the fingerprints
if you have several recovery keys. See [Vault recovery](secrets.md#vault-recovery)
for how Scuro keeps released backups readable across compiler upgrades.

Backups contain the full logical disk size even if the original file is smaller on disk, and
there is no compression or incremental mode. Backups hold no credentials, router identities,
signing keys or VM memory, and no image unless `-with-image` saves the build beside them.

## Read-only volumes

A signed volume holds approved data, such as a model or dataset, that a VM mounts read-only at
`/models` or `/data` (`volumes` in the policy). The signature and a dm-verity hash are
checked before the VM starts.

```
sh images/build-volume.sh ...        # builds a volume from a folder
scuro image sign -volume -name NAME -dir DIR   # signs it with your key
```

## Choose a vault directory or relocate a vault

The default remains `/var/lib/scuro/vaults`. The administrator can select an
existing directory per VM. Use a persistent local Linux filesystem with
working ownership, permissions, file sync and atomic rename. The directory
and its parents must be root-owned, free of symlinks and protected against
group and other writes. Each directory must allow traversal by the VM user
(for example, mode 0755). The helper must be able to write there. Keep the
standard QEMU and TPM sandbox enabled. Avoid user-mounted or removable media.

For example, to allow a dedicated directory on a mounted drive, first check
`scuro ps` and stop all VMs before restarting services. On a host with that
drive mounted at `/mnt/data`, use the following one-time setup. The
drop-in grants access only to the selected directory. It must have a new
filename. Configure the drive to mount at boot before the helper starts.
For an optional drive, use a non-blocking mount configuration such as
`nofail` with an appropriate device timeout. The leading `-` in
`ReadWritePaths` lets systemd start the helper if the directory is absent.
Replace any earlier `RequiresMountsFor` dependency on this drive in the
helper drop-in, or systemd will still require it.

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

For a custom directory, `-mount` names the actual filesystem mount point.
If omitted, the directory itself must be a mount point. Scuro checks for a
different device from the mount point's parent and verifies that the vault
directory is on that device. This applies at any path, including `/srv` and
`/media`. A same-device bind mount alone does not qualify. Use `-mount /`
only when you intend to store the vault on the root filesystem. The
`default` destination takes no mount option.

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

The destination is `DIRECTORY/demo`. Confirm a known file inside the guest
after boot. To return, stop the VM and use `sudo scuro vault move demo default`.
A manually bind-mounted individual vault cannot be exchanged while mounted.
Keep existing bind mounts in place until you have a separate migration plan.

For a **new** name, allocate encrypted storage before its first boot.
The default owner is the invoking sudo user's UID. Use `-owner UID` to select
another owner. Use a policy with the same name and vault size in MiB.

```sh
sudo scuro vault create -size 2048 -mount /mnt/data demo /mnt/data/scuro-vaults &&
scuro vault show demo &&
scuro create -start -reuse-vault -hostname demo -from demo.json -image debian Demo
```

The first boot initializes encryption. A move copies the disk, TPM state and
record, checks SHA-256 on the destination, then atomically switches the
original name to a root-only location record. Scuro removes the old files
after the switch is durable. A move skips writing zero-filled chunks, then
reserves the full disk size at the destination, as when a vault is created,
so a full drive fails the move instead of the running guest. The destination
needs free space for the whole vault. The move reads the full disk for
verification.

The location record pins the mount point and vault ID. If the drive is
missing or the ID differs during startup, the affected VM stays offline.
Other VMs can start. UID guards from interrupted cleanup remain reserved.
Check the helper journal, restore the correct drive, then stop all VMs
before restarting the helper and daemon to repeat the ownership scan.
Never delete the location record or substitute another vault at that path.

A disconnected client can leave the helper finishing the move. Check
`scuro vault show NAME` and the helper journal. If the host loses power,
preserve any unselected copy and hidden `.vault-move-*` or `.vault-location-*`
directories until the selected vault has been unlocked and checked.
Backups remain portable and restore to the default store. Move the restored
vault separately. A restored vault gets a fresh ID.
