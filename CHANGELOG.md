# Changelog

## v0.1.0-alpha.5 (in development)

- Every installation now has the Base and Workbench recipes. Before, `scuro build -list` and
  the Build Image page of Scuro Desktop found them only after a package install. `scuro build`
  builds them from any folder in an isolated builder VM.

- `scuro build -y base` and `scuro build -y workbench` now make the policy that Scuro has for
  that image. Before, they made one without network access and without `scuro exec`, unless
  `-policy-from` named the file. An existing policy still stays as it is.

- `scuro exec -tty VM` opens a shell in a VM that has no SSH server, such as Workbench. Editors
  and other full-screen programs work, and the terminal follows the size of the window.
  `scuro exec -tty VM COMMAND` runs one program in a terminal. The policy needs
  `network.host_exec`, as for other commands. The image needs the guest agent of this version,
  so rebuild older images. See [Run commands and copy files](docs/running-vms.md#run-commands-and-copy-files).
  The Workbench image now has `nano` and `less` for this.

- `scuro exec -check -json` now also prints a result with a reason when a VM does not take
  commands, and `scuro exec -instance ID` uses one boot of a VM only.

- When the service or the guest agent does not confirm a command, `scuro exec` now says that the
  command may have started. Before, it could say that the image is too old. `scuro cp` no longer
  copies again over SSH in this case.

- The summary and the JSON preview of `scuro build` now show the policy that the build writes,
  also for a recipe with another name. The command that repeats a build keeps the recipe and its
  policy. Before, a repeated build of Workbench did not allow `scuro exec`.

- The keys that leave `scuro console` now also work while the VM takes no input. Both
  `scuro console` and `scuro exec` bring back every terminal setting that they let a program change.

- Full-screen programs now look right in `scuro console` too. Scuro removed some of the harmless
  control sequences that they draw with.

- A command in a VM now ends when `scuro exec` is interrupted while the command does not read
  its input.

- A connection that carries data in one direction only is no longer closed after ten minutes.
  This affected long downloads under a full access rule, forwarded ports, connections between VMs,
  and `scuro exec` and `scuro cp` sessions. A connection without any data still ends after ten
  minutes.

- When an older version of Scuro reads a file that a newer version wrote, the message says so.
  Before, it called a good file damaged, and for a secret or a saved VM it advised to remove
  it. The file stays as it is: also `scuro rm` and `scuro secret rm` refuse it. An update of
  Scuro makes it work again.
  `scuro ps -a`, `scuro secret ls`, `scuro report`, `scuro doctor` and the dashboard name each
  saved VM and secret that cannot be used. Before, they left it out.
  `scuro doctor` also says when no VM can start because it cannot read the limits of the host.
  Another user of the host does not learn why such a saved VM or secret cannot be used.

- The new guide [Compatibility and support](docs/compatibility.md) says what stays the same from
  the first beta version, how something is removed, and what is supported or experimental.

- Shell completion knows `scuro kernel build -install`, `scuro agent remove -dry-run` and
  `scuro help -all`.

- `scuro start`, `run`, `restart`, `create -start` and `clone -start` now fail if QEMU cannot
  run the VM, and give the reason of QEMU. Before, they said that the VM was started. A new
  vault or disk of a VM that did not run is removed again. If a VM stops a moment after its
  start, the command says so.

- `scuro logs` still works after a VM started with `-forget-on-stop` has stopped. So you can
  read why it stopped.

- `scuro forward -d` now waits until the forward listens. With `-raw`, it said that the forward
  was started also when the port was in use.

- After `scuro upgrade` installs a newer `debian` image, an image build no longer stops VMs
  whose vaults still need the older one. Before, the builder VM counted as the first use of the
  newer image. A build also leaves no copy of the `debian` image behind.

- `scuro image trust-local` can now add image names to a signing key that the host already trusts.
  Before, Scuro refused a second run.

- `scuro image replace-key` replaces a signing key that is lost or may have leaked. It signs
  the images, the older builds that vaults need, and the volumes with the new key. The host
  then no longer trusts the old key. See
  [Replace your signing key](docs/images.md#replace-your-signing-key).

## v0.1.0-alpha.4

- When a site sends back an eligible credential, its Base64, hexadecimal, percent-encoded and
  JSON-escaped forms are now replaced too. Login user names and credentials under 8 bytes are
  not eligible, and other transformations are not found. A compressed response from a site that
  the VM has a credential for is refused, because its body cannot be checked.
  See [What the router does to responses](docs/secrets.md#what-the-router-does-to-responses).

- The dashboard has new Scuro Dark and Scuro Light themes. Scuro Dark is the default in a
  terminal with 256 colors or more. **Settings › Theme › Terminal** brings back the colors of
  the terminal.

- The dashboard shows where each page belongs, fits narrow terminals better, and opens short
  questions and results over the current screen. Details of a VM, an image, a policy or a site
  scroll to the end. `<` and `>` go to the previous or next VM.

- In the dashboard, Network Activity is now in **Network** and VM Protections is now in
  **Access**. Filters of Network Activity can be combined, and Allow Read-Only leads to the
  review of the policy change.

- The dashboard shows the limits for all VMs, filters the results of Doctor, and shows which
  vaults need an upgrade and whether a backup was checked.

- `scuro doctor` now separates portable image build prerequisites
  (`mkfs.erofs --tar` and `veritysetup`) from source-only Debian build tools
  (`debootstrap`) so package installs do not report a false missing-tool warning.

- `scuro exec -max-bytes N` stops the session if guest stdout exceeds N bytes.
  Agent downloads with `scuro cp -max-mib` also bound incoming tar metadata.

- VMs start and stop faster, images build and install faster, and connections, `scuro exec`
  and `scuro cp` need less work from the processor. A VM powers off as soon as its programs
  have ended.

- Added an offline [Git repository recipe](docs/recipes.md#4-test-or-patch-a-git-repository-offline)
  using `workbench`, `git archive`, `scuro try`, and host-side patch review, and
  updated the Workbench coding-agent recipe to use the isolated builder VM on
  package installs.

- `scuro build` can now build portable native recipes (`base`, `workbench`, and
  portable custom specs) inside a fresh, disposable `debian` builder VM
  (`-backend builder`, default on package installs). The host sanitizes the
  streamed filesystem archive, injects the verified guest agent and workload,
  signs the image, and removes the temporary builder VM and vault on finish or
  Ctrl-C. The packages include the security updates of the Debian release up to
  the date of the snapshot, and the preview names both archives.
  `scuro version -json` advertises `image.build.builder` and portable previews
  report `backend_available: true`.

- `scuro build -backend builder -dry-run -json` validates portable recipe
  inputs and shows the planned builder policy and pinned snapshot.

- Packages include both Base and Workbench recipes. `scuro build -list -json`
  discovers recipes and `scuro build -dry-run -json` reports a structured build
  preview, including policy, compression and signing readiness.

- Source image builds can compress EROFS with LZ4 or Zstandard when the signed
  guest kernel and host tools support the chosen format. Older and custom
  kernels continue to get uncompressed images.

- `scuro image key-status` checks whether your signing key is trusted for an image.
  `scuro image trust-local` lets you [review and grant trust](docs/images.md#trust-your-local-signing-key)
  for specific names before a build or import.
- The image builder can check a [completed filesystem archive](internal/roottar/README.md)
  before it creates or signs an image. This is an internal build step.
  The existing source build and container import commands stay the same.

## v0.1.0-alpha.3

- `scuro net activity VM` shows the sites that a running VM reached and the ones that were
  refused, with the exact reason. The list is only in memory.
  See [Running VMs](docs/running-vms.md#see-which-sites-a-vm-uses).
- `scuro policy apply -allow-read HOST:PORT VM` adds read-only access to one site, now and for
  the next start. Other changes that wait for the next start stay as they are.
  See [Add one site](docs/policy.md#add-one-site).
- In the dashboard, Access › Network Activity replaces Refusals. It shows what each running VM
  reached and what was blocked or failed, with the reason. The details of a blocked site offer
  Allow Read-Only, with a review first.
- `scuro control network` and `scuro control vms` have `-json`. A change that is only partly
  done also prints the state of each VM.
- `scuro limits set` limits the vCPUs and the guest memory of all running and paused VMs
  together. A start that goes over a limit is refused. There are no limits by default.
  See [Limits for all VMs](docs/policy.md#limits-for-all-vms).
- `scuro clone -dry-run` shows the copy of a VM and saves nothing. With `-definition` and `-base`
  from it, a clone is refused when the VM changed since then. The guide now says that
  a clone also copies the public SSH keys for login.
- `scuro cp -max-mib N` limits how much a copy from a VM can write on the host.
- Short network connections, `scuro exec` and `scuro cp` use less memory.
- `scuro vault backup` has `-json`, and `-id` refuses another vault of the same name. The image
  build of `-with-image` is always the one that the saved vault needs. Ctrl-C leaves no
  unfinished file.
- `scuro build -dry-run workbench` works with an installed package, without the source code. The
  packages now also install `erofs-utils`, which `scuro import-oci` needs. `scuro build` shows the
  Debian release and the package snapshot of an image.
- `scuro policy apply -dry-run` also shows what changes at the next start of a running VM.
- `scuro info` and the dashboard name TLS failures on read-only sites: between Scuro and the
  site, or between the VM and Scuro. Before, such a connection counted as opened. HTTP
  requests that Scuro cannot read are listed too.
- The log of the service has a fixed word in `cause` for each connection that did not open,
  such as `port_not_in_rule` or `connect_failed`.
- A VM that checks a key itself (`verify` in its policy) keeps its connection to Scuro when
  the service restarts. Before, Scuro could not read back the policy of such a running VM,
  and `scuro policy show` wrote a policy that Scuro refused.
- `scuro policy apply -json` always has `live_only`. When true, the change was not saved for
  the next start.
- The release has a signed package for 64-bit ARM on Debian, Ubuntu and Raspberry Pi OS, and
  a signed archive for other 64-bit ARM Linux systems. ARM stays experimental.
  See [ARM computers](docs/getting-started.md#arm-computers).
- The archive installer refuses an archive for another architecture before it changes
  anything. A package refuses a host whose kernel cannot limit memory, and says how to correct it.
- The 64-bit Raspberry Pi OS is tested on a Raspberry Pi 5.
  See [ARM computers](docs/getting-started.md#arm-computers).

## v0.1.0-alpha.2

- The source install uses the newest release. The `main` branch has the unfinished next
  version, and `scuro version` says so with `-dev`.
- CPU VMs run on 64-bit ARM Linux, such as a Raspberry Pi 5 with Ubuntu 24.04. This is
  experimental and needs an install from source. GPUs and imported disks do not work there.
  See [ARM computers](docs/getting-started.md#arm-computers).
- Only the newest release gets security fixes.
- When the service cannot start because another WSL2 distribution runs Scuro, its log says
  so. [Only one can run at a time](docs/getting-started.md#windows-with-wsl2).
- A policy can give a VM full Internet: `"host": "*"` with `"access": "full"`, or
  `scuro policy new NAME -network web-full`. The VM can then send data to any public site,
  and Scuro says so wherever it shows the policy. It is never a default. It does
  not open the local network, the host or other VMs, and other rules of the policy stay as
  they are. v0.1.0-alpha.1 refuses such a policy.
- `scuro version -json` lists the optional features of this Scuro in `capabilities`.
- `scuro attest` compares a VM with the image build and the kernel that it started. Before,
  it reported a wrong kernel for a healthy VM whose policy sets `boot.kernel`, such as a
  GPU VM, and a wrong image after the image was replaced while the VM ran.
- In a new Debian VM, `ssh` and Git over SSH work without a setting when the policy allows
  the site on port 22. Before, they did not use the proxy of the VM.
  [An older VM needs a setting](docs/debian.md#ssh-and-git-from-the-machine).
- `scuro attest -json` and `scuro image prune -dry-run`, also with `-json`.
- In a Debian VM, programs that you start through `scuro ssh` get the placeholders of the
  stored secrets that the policy gives to the VM. Before, only `scuro exec` had them.
- The clock of a VM follows the host within a few seconds after the host slept or the VM
  was paused. Before, it stayed behind by that time. This needs the new guest kernel and
  image from `scuro upgrade`.
- The first start of a Debian VM waits for the disk less often. An install that did not
  reach the disk is no longer marked as finished.
- VMs in WSL2 also start when another distribution runs. All distributions share the
  device files, and another one could take the KVM device away from the VMs.
- When QEMU cannot start a VM, `scuro logs` shows its error.
- The packages of new images come from the Debian archive of 2026-12-27.
- `scuro logs -f` goes on with new text until the VM stops. `scuro logs` also works when a
  long log has many characters such as `<`. Before, it failed with an error.
- Scuro keeps the image build that an encrypted vault needs, also for a restored vault
  whose VM has not started yet. Before, `scuro upgrade`, `scuro build` and
  `scuro image rm` could delete that build. The vault then opened only with a saved copy.
  Each start of a VM with an encrypted vault also left one more entry for its image build.
  Now one stays for each build that a vault needs.
- The guest kernels have the protections of Linux against processor flaws such as Spectre
  and Meltdown. They were missing in v0.1.0-alpha.1: a program without root rights
  could possibly read other memory of the same VM. The host does not depend on them.
  `scuro upgrade` gives your images and VMs the new kernel.
- `scuro vault restore` works for backups of any size. Before, it stopped with a `broken
  pipe` error when the restore took longer than 30 seconds. The backup itself is good: restore
  it with this version. A restore that Scuro refuses now also says why.
- On Debian, `scuro import-oci`, `scuro build` and `scuro gpu setup` find the tools in
  `/usr/sbin`. Before, a normal user got the error that `veritysetup` was not found.
- `scuro vault rm -id ""` is refused, as in `scuro disk rm`.
- A power cut or a full disk during an install leaves no empty files in `/etc/scuro`.
  The next install repairs a release key that an unfinished first install left empty.
- An install does not trust the Scuro release keys again if their folder in `/etc/scuro`
  was deleted on a host that already uses them. It asks what to do.
- `scuro upgrade` sees that a guest kernel that was built here lacks the protections above,
  also when its build folder was deleted or kernel.org does not answer. To build the new
  kernel, Scuro can still need the network.
- `scuro vault upgrade -policy FILE NAME` works for a vault without a saved VM, such as a
  restored one. Before, nothing could open such a vault after another VM had used a newer
  build of its image.
- `scuro info`, `scuro policy apply` and the dashboard say which secrets a VM or its guest agent holds.
  Before, the dashboard said for every secret that the VM never holds the value. That is
  wrong for a secret with `verify`, and for one that is sent to another VM.
- `scuro upgrade` prints the digest that a policy with `image.digests` needs for the new
  image, and says how to upgrade an imported image.
- When a package upgrade refuses to start because VMs run, the installed package stays
  complete. Before, `apt` called it not fully installed until the next install.
- After a power cut during an install, no VM starts until the install is complete. Before,
  a restart of the host made Scuro forget that files were still missing.
- When a package install did not finish, `scuro start` and `scuro doctor` say so and how
  to go on.
- When background forwards cannot be read, `scuro forward ls`, `scuro report` and the
  dashboard say why. Before, they showed `exit status 1`. They also say it when only the
  addresses cannot be read.
- On Fedora, `scuro doctor` and the installer name the package `veritysetup`. Before, they
  named `cryptsetup`, which does not have the program, so building or importing an image
  still failed. The RPM package installs it now.
- `scuro doctor` and the installer check that the kernel can limit the memory, the
  processor time and the number of processes of a VM. Before, the root helper stopped at
  its start with an unclear error.
- `scuro peer add` says what to do when `ssh` cannot log in to the other host.
- `scuro ssh -check` reports a VM whose SSH server does not answer yet with a warning, not
  as an error. The exit status is still 1.
- A user who creates a VM with the name of another user's removed VM can no longer read
  the last log of that VM.
- In `scuro console`, Ctrl-] then q also works while Ctrl is still held, and `~~.` leaves
  the console with and without an SSH session. The messages name these two ways.

## v0.1.0-alpha.1

This is the first preview.

- Install Scuro from a Debian, RPM or Arch package, from an archive, or from source.
  A release includes the programs, a signed CPU guest kernel and a signed Debian image.
- Create a VM with a label and log in with `scuro create -connect LABEL`. The Debian
  machine keeps its system and your files in an encrypted vault.
- Start, stop, restart, pause, resume, rename, clone and remove VMs. Copy files, run
  commands, open SSH and forward ports.
- Give each VM a policy. It sets the resources, the Internet destinations, the
  connections to other VMs and the protections that the VM requires. Preview a
  change before you apply it.
- Run one task in a temporary VM with `scuro try` and copy the result out.
- Group VMs in projects and check that their policies allow only the listed connections.
- Keep credentials on the host. The policy router adds them to the HTTPS requests of a
  VM.
- Back up a vault, verify the backup and restore it.
- Upgrade the guest kernels, images, GPU driver and VMs of a host with one command,
  `scuro upgrade`. `scuro upgrade -check` lists what is out of date.
- Build and sign images, or import a container image or a VM disk.
- Use the same functions in the terminal dashboard. AI agents can use them through the
  MCP server, within the limits that you set.
- Scuro channels, signatures and vault backups combine classical and post-quantum
  cryptography. The [security model](docs/security.md) says what this covers.

Known limits:

- Peers, WSL2, GPU passthrough and `scuro agent install` are experimental.
- GPU VMs need an NVIDIA GPU of the Turing generation (GTX 16, RTX 20) or newer. Scuro
  refuses other GPUs. CPU VMs do not use the GPU, so they run on any host.
- The host must be an x86-64 Linux system with systemd. macOS and ARM are not supported.
- The host administrator can read the memory, keys and data of every VM.

See the [feature list and use cases](docs/features.md) and the
[installation instructions](docs/getting-started.md).
