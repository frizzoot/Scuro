# Images

A native image contains a read-only root filesystem, the guest agent, and the files and programs for the guest. Its manifest identifies the guest kernel. Scuro checks the image signature before startup. The host must trust the signing key.

This page covers building, signing, updating, moving and cleaning up images. To bring in a
VM or container you already have, see [importing](import.md).

## Build an image

```sh
scuro build                      # asks for what is missing
scuro build NAME                 # builds images/NAME/spec.json
scuro build -y NAME              # asks nothing; uses the spec and defaults
scuro build -dry-run NAME        # checks the inputs and builds nothing
```

Run with no name on a terminal, `scuro build` walks you through plain questions. Each one
says what it is for and offers what it found: saved specs, installed images, kernels,
NVIDIA versions, workload files. At the end it shows a summary and the equivalent flags and
asks before it builds.

Outside a source checkout, a build needs `mkfs.erofs`, `veritysetup` and `sudo`, and runs in an
[isolated builder VM](#build-with-the-isolated-builder-vm). In a source checkout, it also needs
`make`, `go` and `mkosi`. Add `-backend builder` there to use the builder VM in place of mkosi.
The debian image uses `debootstrap` and the Debian archive keyring in place of mkosi.

### Discover and preview recipes

Every installation has the Base and Workbench recipes, their workload and
policy files, and pinned Debian package defaults: in `/usr/share/scuro` from a
package, and in `/usr/local/share/scuro` from the source or the release archive.
Preview and build them from any directory outside a source checkout. Base makes one
web request and powers off. It shows that an image works on this host.

```sh
scuro build -list -json
scuro build -dry-run -json base
scuro build -dry-run -json workbench
```

The JSON commands use `schema_version: 1` and advertise `image.build.json` in
`scuro version -json`. The list gives names and descriptions. A preview reports
the backend, pinned archive, requested packages, workload, policy, kernel and
signing readiness. The installed recipes report `backend: "builder"` with
`backend_available: true` and advertise `image.build.builder` in
`scuro version -json`. Previews that are not portable (such as a custom kernel)
report `backend_available: false` and need a source checkout to build. A source
checkout previews its own recipes and can run its build commands.

`packages` lists requested packages. Dependencies and the final package inventory
are determined during the build. `compression` reflects the verified guest kernel's
capabilities. The preview warns when the kernel cannot use the requested codec.
The build checks the host tool before compressing. `policy_preview.action`
is `write` for a policy that the build writes, `reuse` for an existing policy, `template`
for the policy of the recipe, which the build writes only with `-y`, or `none`. Add `-y` to
the preview to see the policy of a build with `-y`. Use `signing.trusted_for_name` to check
whether installation needs a grant.

JSON previews do not ask questions, build or write settings. They reject `-save`,
`-download-only` and `-i`.

### Build with the isolated builder VM

```sh
scuro build -dry-run -json workbench
scuro build -y workbench
scuro build -backend builder -y workbench
```

Portable recipes can build inside a fresh, disposable Debian VM instead of
running `mkosi` on the host. This is the default outside a source checkout. In a
source checkout, select it with `-backend builder`.

Portable recipes use Debian main, the signed CPU kernel, and one of the
shipped `base` or `workbench` workloads. A recipe can use the short workload
name or its shipped relative path. Host files and trees, arbitrary workload
paths, custom kernels, and an unpinned archive are refused. Previewing reports
`builder_source`, `builder_security_source` (for a Debian release with security
updates) and `builder_policy`, and reports a missing or unverifiable
CPU kernel as a warning.

Each build starts a new disposable VM (`scuro-builder-...`) from the installed
`debian` image with a fresh encrypted vault, measured boot, and a required
secure guest channel. It permits read-only HTTPS to `deb.debian.org` and
`snapshot.debian.org` only, with no SSH listeners, VM routes, or GPU. Changing
the resulting VM's policy flags has no effect on the builder policy.

Inside the builder VM, `mmdebstrap` assembles the pinned Debian packages,
including the updates and security updates of the release up to the same date, and
streams the archive to the host. The host treats that stream as untrusted: it
checks archive limits, strips privileged modes and special files, captures the
package inventory, injects the host's verified `scuro-agent` and `workload.json`,
builds the EROFS and dm-verity image, signs it with the local key, and installs
it through `scuro-helper`. When the build finishes or is interrupted with
Ctrl-C, Scuro stops the builder VM and deletes its disposable vault.

A builder VM can start a `debian` image that no other VM has used yet. This does
not count as the first use of that release, so a VM whose vault still needs the
older one can start during and after the build. A builder VM starts only once.

Before installing, enroll your local signing key for the image name with
`scuro image key-status -name NAME` and `scuro image trust-local -scope NAME`
(or pass `-no-install` to build a local candidate without installing).

### EROFS compression

`scuro build` prefers LZ4HC compression when the selected signed guest kernel
supports LZ4 and the host's `mkfs.erofs` lists LZ4HC. Use `-compress zstd`
to request Zstandard, or `-compress none` to build an uncompressed image.

Scuro checks the kernel configuration authenticated by the signed bundle.
With an Alpha 3 kernel, a custom `-kernel FILE`, or a host tool without the
requested compressor, Scuro reports the reason and builds an uncompressed
image. The image contains the selected kernel. Choosing a new kernel leaves
existing signed images and sealed vaults on their recorded boot until they
are upgraded. See [Changing the kernel for a vault](kernel.md).

### The spec

An image is described by a **spec**: a strict JSON file in `images/NAME/spec.json`.
Unknown fields are errors. Every field is also a flag, and flags replace a spec's single
values and add to its lists. Relative paths in a spec start at the top of the Scuro checkout.

Each image has one folder in the checkout:

| File | What it is |
|---|---|
| `images/NAME/spec.json` | How to build the image |
| `images/NAME/policy.json` | The policy that comes with it. The installer and the packages install the `debian` one |
| `images/NAME/workload.json` | The program the VM runs at start |
| `images/NAME/tree/` | Files copied into the image or the system |

`images/debian/policy-gpu.json` is the `debian-gpu` policy that `scuro gpu setup` writes.
The parts all images share are in `images/mkosi/` (the package build), `images/kernel/`
(the guest kernels) and `images/gpu/` (the NVIDIA modules and driver volume).

A spec has one of two shapes. The image itself holds the software in `packages` and `trees`,
for a workload that starts the same every time. With `system`, the image holds only the
agent and installer tools, and each machine installs `system.packages` and `system.tree`
into its own vault on its first start, for a machine you log in to and change:

| | Software in the image | Software in the vault (`system`) |
|---|---|---|
| Example | `workbench` | `debian` |
| Packages | `packages` | `system.packages` |
| Files | `trees`, `files` | `system.tree` |
| The root file system | Read-only, the same at each start | The machine's own, kept in its vault |
| Updates | Build and sign the image again | `apt` in the machine. Rebuild for a new agent or kernel |

The table maps each build field to its command-line option.

| Field | Flag | Meaning |
|---|---|---|
| `name` | `-name` | Image name |
| `kernel` | `-kernel` | Signed `cpu`/`gpu` selection, or an explicit custom vmlinuz ([kernels](kernel.md)) |
| `release` | `-release` | Debian release, such as `trixie` |
| `snapshot` | `-snapshot` | Package archive date (`YYYYMMDDTHHMMSSZ`), replacing the pinned one in `images/mkosi/mkosi.conf` |
| `packages` | `-package` (repeat) | Extra packages |
| `repos` | `-repo` (repeat) | Extra Debian components, such as `non-free` (added by itself with `nvidia`) |
| `nvidia` | `-nvidia` | NVIDIA driver version: user space, modules and test tools |
| `workload` | `-workload` | File installed as the program the VM runs at start |
| `files` | `-file SRC:DEST[:SHA256]` | A program copied in. A wrong checksum stops the build |
| `trees` | `-tree` | A folder copied over the image root. A file in it takes the place of a file or link in the image. A folder where the image has a link, such as `bin`, stops the build: use `usr/bin` |
| `login_home` | `-login` | Give the workload user this home and a login shell |
| `system` | (spec only) | A Debian system the machine installs into its vault on its first start (`packages`, `tree`). See [The Debian machine](debian.md). |
| `needs` | (spec only) | Required resources. For both disks use `{"vault": true, "scratch": true}`. Scuro adds the vault and software sources for a `system` image, host SSH access if it includes `openssh-server`, and scratch for `writable_paths`. |

Scuro selects the build kernel in this order.

1. Use `-kernel` if given. Otherwise keep a custom kernel path in the spec.
2. For managed kernels, `SCURO_KERNEL` overrides the spec if set.
3. Use the spec's managed kernel, or `cpu` by default. With `-nvidia`, an implicit CPU selection changes to `gpu`.

A missing signed selection stops the build. Scuro does not fall back to a build in your home directory.

Paths may use `~/`, `${VAR}` and `${VAR:-default}`. Other switches: `-no-install` (build
without installing), `-unpinned` or `SCURO_UNPINNED=1` (use the live package archive, which is not
reproducible), `-root DIR` and `-key FILE`.

An image with a `system`, such as `debian`, downloads its packages several at a time and keeps them in
`build/debian-packages`. The next build downloads only what changed. Every build checks each package against
the archive's signed index again. `-download-only` fetches the packages without building the image and without `sudo`.
You can delete the folder at any time.

### A policy comes with it

A VM cannot run without a [policy](policy.md), so `scuro build` also makes one. After the
image questions it asks whether to create a policy, copy an existing one or skip. It asks
for CPU cores, memory, the GPU, the internet hosts the VM may reach, the VMs it may call and
the ports it serves. Anything not granted is denied. The policy is checked, shown in the
summary and written to `~/.config/scuro/policies/NAME.json` once the build succeeds.
An existing file is replaced only if you agree. Then `scuro create -from NAME LABEL` makes a VM from it.
With `-y`, a build of `base`, `debian` or `workbench` uses the policy that Scuro has for it,
also when `-name` gives the image another name. The flags below change that policy. Later
builds use the policy that exists.

The summary of a build ends with the command that repeats it without questions, for the same
image and the same policy.

Any of these flags makes a policy without questions:

| Flag | Meaning |
|---|---|
| `-policy-from X` | Start from policy X (an installed name or a file). |
| `-vcpus N`, `-memory MIB`, `-scratch MIB` | Resources. |
| `-insecure-plain-scratch` | Do not encrypt the scratch disk (insecure). |
| `-gpu-card CARD` | Select one GPU by PCI address or use `auto`. |
| `-gpu-device ADDR` | Specify one PCI function. Repeat for each function. |
| `-allow-read HOST:PORT[,PORT]` | An internet host it may read from: GET, HEAD and OPTIONS only (repeat). |
| `-allow-full HOST:PORT[,PORT]` | An internet host or address range it may fully connect to (repeat). |
| `-route NAME:PORT` | Another VM it may call (repeat). |
| `-listen PORT:WHO[,WHO]` | A port that the VM serves. Use `host` for this host. Repeat as necessary. |
| `-volume NAME[:MOUNT]` | A read-only data volume (repeat). |
| `-no-policy` | Neither ask about nor write a policy. |

Use one GPU selection flag type. The card or device list you specify replaces the GPU selection in a policy template. With `-nvidia` and a detected NVIDIA GPU, the default for a new policy is `-gpu-card auto`. See [GPUs](gpu.md).

### Debian inside

Every image is Debian inside, whatever the host runs. Packages come from one pinned
snapshot of `snapshot.debian.org` (set in `images/mkosi/mkosi.conf`), so the same inputs
give the same image. To move to newer packages, change `Snapshot=` and `SourceDateEpoch=`
there together and rebuild.

Some builds need inputs prepared first: `scuro gpu setup` builds the guest GPU modules, and
`images/build-volume.sh` builds a read-only data volume (for example, a model).

## Optional images

`debian` is the default image and the only one the packages install. The packages and the checkout
also carry these specs as optional extras. Each builds with `scuro build NAME`. In a checkout, that
needs `mkosi` 25 or newer, or `-backend builder`.

| Spec | What it is | Policy |
| --- | --- | --- |
| `base` | The smallest image: fetches one web page and powers off. A quick check of a new host | `images/base/policy.json` |
| `workbench` | Python, git, curl, nano and other tools, idle until stopped, for `scuro exec`, a shell with `scuro exec -tty` and AI agents | `images/workbench/policy.json` |

## Signing and trust

The root helper starts a VM only from an image whose manifest is signed by a key it trusts. The
manifest pins the kernel by SHA-256 and the root filesystem by its dm-verity root hash, so
one signature covers the kernel and root filesystem. The manifest also records image requirements (see `needs` above).
If a policy omits a vault or scratch disk that the image requires, the root helper blocks startup.
The terminal dashboard adds missing requirements when you configure a new VM. Someone who can write to the images folder
but does not hold your private key cannot make the host boot their image.

### Keys

| File | Where | Who sees it |
|---|---|---|
| `image-signing.key` | `~/.config/scuro/` (mode 0600) | Only you |
| `image-signing.pub` | `~/.config/scuro/` | Anyone |
| `NAME.pub` | `/etc/scuro/image-keys/` (root-owned) | The host, re-read on every VM start |

The archive installer makes your key pair and installs the public half. A Debian package
install starts with the release publisher for `debian`. **Back up `image-signing.key`.**
If one file is missing or the pair does not match, restore the original pair. If the private
key is lost or may have leaked, [replace the key](#replace-your-signing-key).

### Trust your local signing key

Before building or importing an image, check the name you plan to use. Run these commands
as your regular user. To prepare `workbench`, start with a read-only check.

```sh
scuro image key-status -name workbench
```

If the result says `ready`, skip the rest. If both files are missing, run
`scuro image keygen`. Once you have a matching pair, preview the grant.

```sh
scuro image trust-local -scope workbench -dry-run
```

Check the full signer ID, the `scope` line, any existing grants and the destination.
This grants **host-wide** trust for images and read-only volumes under those names.
Another publisher may already sign the same names. Avoid granting your own key a
release name such as `debian`. If the grant is correct, install it and check it.

```sh
scuro image trust-local -scope workbench
scuro image trust-local -scope workbench -check
```

Give one `-scope` per name, for example `-scope workbench -scope base`. A quoted prefix like
`-scope 'local-*'` includes future names beginning with `local-`. An empty scope or `*` is
refused. The optional `-key PUBFILE` selects a public file that must match the default
private key. Its own scope limits what you can grant. A volume-only key cannot be enrolled.

Only installation asks for confirmation in a terminal and runs the installed helper with
`sudo`. It receives the reviewed public key and scopes and creates
`/etc/scuro/image-keys/local-<user>.pub`. If you need more names later, run the command
again with the new names. Scuro adds them to the file and keeps the earlier names. It never
replaces a file that holds another key. Grants add up across files.
A narrow grant cannot reduce earlier trust for all names. If all requested names are already
covered, Scuro leaves the store alone. Neither `-dry-run` nor `-check` changes trust.
`-check` fails if the pair is unusable or the host does not cover every requested scope.

For automation, `scuro image key-status -json -name workbench` exits 0 for a completed
query. Look for `state` equal to `ready`. `trusted_for_name` checks the actual private signer
against the host store, even if the local public file needs repair. `next_command` is empty
when no command is needed or a person must resolve a problem. If the trust store is missing,
unsafe or unreadable, the query fails even before you create a key pair. This check covers
signing trust only. Installation still checks the image and release.

### Replace your signing key

Replace your signing key when one of these is true:

- You lost the private key.
- The private key may have leaked, so another person may have a copy of it. Examples are a stolen
  computer, or a backup that other people can read.

It is not enough to make a new key with `scuro image keygen`, because the host still trusts the old key.
If you then remove that trust, the images that the old key signed no longer start. Use
`scuro image replace-key`, which signs those images with the new key and then removes the trust.

First list what the old key signed on this host:

```sh
scuro image replace-key -dry-run
```

The list shows the files that trust the old key, the images, the older builds that vaults need, and the
volumes. A person with a copy of your private key can sign images too. If you do not recognize an item,
remove it before you continue. Then replace the key:

```sh
scuro image replace-key
```

The command makes a new key pair and signs every item in the list with it. The host then trusts the
new key for the same image names, and no longer trusts the old key. The images, their release numbers
and the vaults do not change. Running VMs are not affected.

While the command runs, the host trusts both keys. If the command stops before it is complete, run it
again. If another image of the old key is installed after the list is made, the command stops and asks
you to run it again.

**Back up the new private key.** Scuro keeps the files of the old key in the same folder, as
`image-signing.old-*`.

#### If the key files are gone

If `image-signing.pub` is also lost, or the whole folder `~/.config/scuro`, Scuro cannot know which key
was yours. Run `scuro image replace-key`. It lists the keys that this host trusts, with the file and the
image names of each key. Your key is usually in `local-<user>.pub`. Then run the command with its ID:

```sh
scuro image replace-key -old KEY-ID
```

If you already made a new key with `scuro image keygen`, this command uses that key.

- Do not replace the key of [another builder](#trust-another-builder). This host would then refuse
  their next images. The command shows a warning when your key folder has no copy of the key.
- Scuro does not replace `scuro-release.pub`, the key of the Scuro releases.

#### Other hosts

Other hosts still trust the old key. On each of them, install the new public key in
`/etc/scuro/image-keys/` and delete the old one. Then copy the images again with `scuro image pull`.

#### Older vault backups

A vault backup from before the replacement can contain an image build that the old key signed. Make new
backups after you replace the key. To restore an older backup:

1. Put the old public key in `/etc/scuro/image-keys/` again, with a
   [`scope` line](#limit-a-key-to-some-image-names) for the name of that image.
2. Restore the backup.
3. Run `scuro image replace-key -old KEY-ID` with the ID of the old key. It signs the restored build
   with your current key. The host then no longer trusts the old key.

The kernel signing keys are a different key pair. This command does not change them.

### Trust another builder

To trust another builder, check their public key through a channel you trust, then put
their `.pub` file in `/etc/scuro/image-keys/` as root under a name of its own (never
overwrite an existing key). To revoke a key, remove all grants for its signer ID and keep
the folder. Images it signed stop starting at once. This also works for the Scuro release key, `scuro-release.pub`:
an upgrade does not put it back.

### Limit a key to some image names

A key without a scope can sign any image name. To restrict a publisher, keep the
first line of the verified public key file intact and add a `scope` line below it.
The two values in angle brackets stand for the original Base64 public keys.

```text
scuro-image-pubkey-v2 <Ed25519-base64> <ML-DSA-65-base64>
scope acme-* tools
```

Each entry is an exact name or a prefix ending in `*`. An image or volume signed by that key
under any other name is refused when signing, when starting and in `scuro attest`, and the
message says what the key is trusted for. A bare `*` is refused, and so is any line the code
does not recognize: a key file it cannot understand stops the host from starting VMs rather
than trusting the key more widely than it says. Scopes also keep release numbers apart, so
two publishers with different prefixes can never move each other's rollback floors.
Add `usage volume` to trust the key for signed data volumes. GPU setup combines it with `scope nvidia-*` for its local trust record.

### Sign an image

`scuro build` signs every image it makes. To sign an image again on purpose:

```sh
scuro image sign NAME...        # or: scuro image sign -all
```

This signs as you, with your private key, and hands the signed manifest to the root helper. The
helper never sees your key. It installs the manifest only if the signature checks out and the
manifest describes the files already installed. Sign only images you built yourself: your
signature is what tells the host an image is yours.

Each image folder holds `manifest.json` (with the kernel hash and release number) and
`manifest.sig`, an Ed25519 signature and an ML-DSA-65 signature over the image name and the exact manifest bytes. Both signatures must verify under the same trusted publisher.
For a reviewed build, use `scuro image sign -key image-signing.key -name NAME
-dir REVIEWED_DIR -preserve-manifest` to refresh its signature and keep the
exact manifest bytes and release number. Trust the new public key before you
install the refreshed build.
A manifest cannot be edited, or copied under another image's name.

### Pin an exact image in a policy

A policy can name the exact manifest it expects: `image.digests` holds `sha256:` followed by
the SHA-256 of the manifest bytes (`sha256sum /var/lib/scuro/images/NAME/manifest.json`).
Any change to the manifest, including a new release number, changes the pin. For an imported
disk, use the SHA-256 of the initial raw disk template after conversion.

### Rollback protection

A signature proves an image is yours, but an old build of yours is still validly signed.
Without more, someone who can put files in the images folder could swap today's image for an
older one with a bug you have since fixed. Rollback protection stops that:

- Every manifest has a release number covered by the signature. `scuro build` and
  `scuro image sign` pick the next one for you.
- The host remembers the newest release it has used of each image and never lets that number
  go down. The [builder VM](#build-with-the-isolated-builder-vm) does not change it.
- The host refuses to start an older release, and `scuro image ls` lists it as not usable.

To use an older build, sign it again with `scuro image sign NAME`. This gives
it a new, higher release. Images signed before release numbers existed show `none` and are
protected once re-signed or rebuilt.

Turning protection off is always labeled insecure:

| Where | Setting | Effect |
|---|---|---|
| One VM | `"rollback_protection": "off_insecure"` under `image` | That VM may start an older build |
| One VM | `"rollback_protection": "required"` under `image` | The VM refuses an older build even if the host has protection off |
| Whole host | `scuro-helper -insecure-allow-image-rollback` | Older builds start, unless a VM requires protection |

When booting a newer release, the root helper starts QEMU paused and waits for its
control socket before raising the rollback floor. It resumes QEMU after the
rollback check. If resuming fails after the floor moves, fix the QEMU error
and retry the same release. An older signed image still needs a new deliberate
signature if you choose to use it again.

### Common errors

| Message | What to do |
|---|---|
| `image X is not signed` | `scuro image sign X` |
| `signature by key ... does not verify against any trusted key` | Re-run the installer, or re-sign with a trusted key |
| `image X is release N, older than release M already used on this host` | Rebuild with `scuro build X`, or re-sign on purpose |
| `image X has no release number, and the policy requires rollback protection` | `scuro image sign X` |
| `kernel does not match the signed manifest` | The kernel file changed after signing: rebuild, or re-sign |
| `no trusted image keys in /etc/scuro/image-keys` | Re-run the installer |

## Keep images up to date

A VM is made of four separate things: its policy, its read-only data volumes, its image and
its kernel. Change the cheapest one that does the job. [When to rebuild](when-to-rebuild.md)
lists common changes and which layer each touches. In short:

- New packages, a new workload or newer guest security updates: rebuild the image
  (`scuro build NAME`, and bump `snapshot` for package updates).
- A new kernel release: `scuro kernel install -dry-run cpu BUNDLE.tar`, install the signed release, then rebuild the images that should use it
  ([kernels](kernel.md)).
- To use the same image with different rules, limits, or resources, edit the policy.

A running VM keeps its old image until it is restarted. A vault is sealed to the boot it was
created under, so rebuilding an image can lock it: back up first and approve the change
(`scuro vault upgrade`, see [storage](storage.md)).

## Move an image to another host

A host that can run images but cannot build them (for example a fresh WSL2 distribution) can
fetch one from a host that can:

```sh
scuro image pull USER@HOST IMAGE
```

`IMAGE` defaults to `debian`. This streams the signed image over SSH, checks the signature,
the signer's permitted names and the kernel hash, then installs it atomically. It does not
start a VM, and it does not move policies, secrets, TPM state or vaults. Imported disks
cannot be pulled.

Before you pull:

- Both hosts need a current Scuro install, and SSH must already work with a key or agent.
  Add the source's host key to your known hosts. Scuro rejects unknown or changed keys
  and password prompts are off.
- The destination must **already trust the image's signer**. Install the builder's public key
  as described under [Keys](#keys). `scuro image pull` leaves trusted keys unchanged.
- The image name must not exist on the destination, and the release must be newer than any
  release the destination has used under that name.
- Allow room for one image in your temporary folder and another in `/var/lib/scuro/images`.

Run the command as your normal user. The command uses `sudo` for the final installation. If something is
interrupted, nothing is installed. A failure after the final step is reported as an
installed image with unfinished bookkeeping: look at `scuro image ls` before trying again.
To check that the image boots, start it with a policy. Examine its logs.

## See and clean up images

```sh
scuro image check NAME       # verify one image; exit nonzero on refusal or absence
scuro image ls               # every image, its release, size and whether it can start
scuro image rm NAME...       # delete images (asks first; -y skips the question)
scuro image prune -dry-run   # list the images that cannot start
scuro image prune            # delete images that cannot start (asks first)
scuro image recover          # reclaim leftovers of an interrupted copy or start (root)
scuro image reconcile NAME   # finish bookkeeping after an interrupted update (root)
```

A script that reviews an image and deletes it later can give the digest of the reviewed build:
`scuro image rm -manifest DIGEST NAME` refuses when another build has the name now.
`scuro image ls -json` gives the digest as `manifest`.

If an encrypted vault on the host needs the build that `scuro image rm` deletes, a private
copy of it stays, so the vault can still open. The command says so.

`scuro image ls` shows a note when images were built with an older kernel than the one you
have now.

`recover` reclaims private working folders that an interrupted copy or VM start left behind,
and only when it can prove they are unused. Each result is **removed**, **active** or
**retained** with a reason. It never touches installed images, signing trust, release
numbers, vaults or TPM state, and it keeps anything a stopped vault may still need to boot.
Add `-y` to skip the question and `-json` for scripts. `reconcile` handles the rarer case
where an update was interrupted after the new image was installed but before its release
number was recorded. It checks trust and ownership again, records the release and never
lowers an existing one.

### Verify the publisher and update an existing copy

On the builder, run `scuro image check -export-key pi.pub pi-demo`.
This writes a **new** public key file scoped to that exact name. Compare the
printed SHA-256 of the hybrid public key with the trusted publisher's ID.
The file hash is different. Transfer the file over authenticated SSH,
verify its contents and scope, and enroll it separately as described under
[Keys](#keys). Checking and transferring never enroll keys.

On the receiving host, back up any affected vaults with `-with-image` first.
Stop the affected VMs before changing their boot. First preview the
publication:

```sh
scuro image update -dry-run USER@HOST pi-demo
```

Check the release and the publisher in the preview. When they are what you
expect, install the update and verify it:

```sh
scuro image update USER@HOST pi-demo &&
scuro image check pi-demo
```

Each invocation copies the signed bundle. Omit the preview to review and
confirm in one transfer. Use `-y` only to approve unattended publication.
The existing and incoming builds must verify under the same trusted publisher.
Scuro checks the two manifest digests again under the publication lock,
retains the old files for vault resealing, and atomically installs only a
newer release. The release floor advances. The previous build remains available
for maintenance, but a normal boot below the floor is refused. The root
filesystem is verified by dm-verity at boot. See `image reconcile` for an
interruption after publication.

Review any explicit policy digest pins. For each affected sealed vault,
separately run `scuro vault upgrade NAME`, review the measured changes, then
`scuro start NAME`. See [vault recovery](storage.md) before retrying a failed
boot. An image update never approves a vault change.
