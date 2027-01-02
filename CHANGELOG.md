# Changelog

## v0.1.0-alpha.5 (in development)

- `scuro control network block NAME` blocks the network of a single running VM. Previously, a block
  always applied to all VMs of the user, and it also stopped the access from the host. With the new
  command, the VM loses its connections to the Internet, to services on the host, to other VMs and
  to paired hosts, and its port forwards stop. `scuro ssh`, `scuro exec` and `scuro cp` still work,
  so a suspicious VM can be examined while it cannot send data anywhere. The block ends with
  `scuro control network restore NAME` or when the VM stops. In the dashboard, the key is `N`.
  [Network block for one VM](docs/running-vms.md#network-block-for-one-vm) describes the details.

- `scuro watch -json NAME` reports the status of a running VM as JSON, followed by each change until
  the VM stops. The status includes the state of the VM, its CPU, memory and disk use, its network
  activity, its data limit and its network blocks. Previously, a program that monitors a VM had to
  run several commands repeatedly to collect this data. [VM status for other
  programs](docs/running-vms.md#vm-status-for-other-programs) describes the format.

- `scuro session -json` lets another program run many `scuro` commands over one connection. Scuro
  Desktop uses it to manage a remote host with a single SSH login, instead of a login for each
  command. [Many commands over one connection](docs/cli.md#many-commands-over-one-connection)
  describes the format.

- `scuro terminal -json NAME` lets another program, such as Scuro Desktop, display a terminal of a
  VM in its own window. Scuro interprets the control sequences from the VM and sends the program
  only text and colors. This prevents the VM from using control sequences to manipulate the program
  or the clipboard. [VM terminal in other
  programs](docs/running-vms.md#vm-terminal-in-other-programs) describes the format.

- The dashboard has a new page, Live View (key `w`), which displays one running VM and updates
  automatically. It shows the CPU, memory and disk use of the VM, its allowed and blocked
  connections, the remaining part of its data limit, and its console log. A blocked site can be
  given read-only access directly from this page, after a review of the policy change. [Live
  View](docs/dashboard.md#live-view) describes the page.

- Live View can also display a terminal in the VM next to its connections, so the effect of a
  program on the network is visible while it runs. `O` opens a shell through the guest agent, and
  `o` logs in over SSH. All keys then go to the VM until Ctrl-] returns them to the dashboard. Scuro
  asks for confirmation before it pastes more than one line, and before it closes the terminal,
  because this stops the programs that run in it. [Terminal in Live
  View](docs/dashboard.md#terminal-in-live-view) describes the keys.

- The dashboard can open a shell in a VM that has no SSH server, such as Workbench, with the key
  `O`. Previously, the dashboard could only log in over SSH.

- `scuro logs -instance ID NAME` prints the console log only if the VM still has this instance ID. A
  VM gets a new instance ID at each start, so a script can use this option to avoid reading the log
  of a later start.

- `scuro ssh` and `scuro cp` now always open their own SSH connection. Previously, they could reuse
  an open connection if `ControlMaster` was set in the SSH configuration of the user. A network
  block for the VM then also ended `scuro ssh`, because both used the same connection. Plain
  `ssh NAME.scuro` still uses `ControlMaster`.

- The guide and the dashboard now state that a network block for all VMs also stops `scuro ssh`,
  `scuro exec` and port forwards. This behavior is not new, but it was not documented.

- The Base and Workbench images can now be built on every host and from any directory. Previously,
  only the packages installed the recipes for these images. After an installation from source or
  from the archive, `scuro build -list` and the Build Image page of Scuro Desktop did not list them
  outside the source directory.

- `scuro exec` now works in a VM from `scuro build -y workbench`. Previously, this command and
  `scuro build -y base` created a policy without network access and without `scuro exec`, unless
  another policy file was named with `-policy-from`. They now install the policies that are supplied
  with Scuro for these images. An existing policy with the same name is not changed.

- `scuro exec -tty VM` opens a shell in a VM that has no SSH server, such as Workbench. Previously,
  `scuro exec` could run commands but had no terminal, so editors and the line editing of a shell
  did not work. Full-screen programs now run, and the terminal follows the size of the window.
  `scuro exec -tty VM COMMAND` runs a single program in a terminal. The Workbench image now includes
  `nano` and `less`. As before, the policy of the VM must allow `network.host_exec`. The image must
  contain the guest agent of this version, so older images must be built again. [Run commands and
  copy files](docs/running-vms.md#run-commands-and-copy-files) describes the options.

- VMs without systemd, such as Workbench, now have the correct hostname. Previously, no program in
  these VMs set the hostname, so the prompt of a shell displayed `(none)`. The image must be built
  again to get this correction.

- `scuro ssh -instance` now refuses an empty ID, like the other commands with this option. The
  option limits a login to one start of a VM. Previously, `scuro ssh` ignored an empty ID, for
  example from an unset variable in a script, and logged in even if the VM had been restarted.

- Two builds of the same image with the isolated builder now produce identical images. Previously,
  each image contained the random name of its temporary builder VM in `/etc/hostname`, so two builds
  could not be compared.

- `scuro gpu take` now works after an update of the NVIDIA driver on the host. Previously, it failed
  until the next reboot and reported that a program was using the card, even if none was. An update
  can also remove the driver that the host needs when the card is returned to it. In this case,
  `scuro gpu take` now stops with an error before it closes the desktop.

- Scuro can now be uninstalled after `scuro gpu take` failed. Previously, the uninstaller stopped
  and asked for `scuro gpu give`, which did not help because the host already had the card.

- `scuro exec -check -json` now reports the reason as JSON if a VM cannot run commands. Previously,
  it printed JSON only if the VM was ready. In addition, `scuro exec -instance ID` runs a command
  only if the VM still has this instance ID. This prevents a script from running a command in a VM
  that was restarted or replaced.

- `scuro exec` now reports that a command may have started if the connection breaks before the VM
  confirms it. Previously, it could report that the image was too old, which could lead a user to
  run the same command twice. For the same reason, `scuro cp` no longer repeats such a copy over
  SSH.

- The summary and the JSON preview of `scuro build` now always show the policy that the build
  writes. Previously, they could show a different policy if the image had another name than its
  recipe. The command that Scuro prints to repeat a build now uses the same policy as well.
  Previously, a Workbench image that was built with this command did not allow `scuro exec`.

- The exit keys of `scuro console` now always work. Previously, they had no effect while the VM was
  not reading its input, for example because it was busy. `scuro console` and `scuro exec` now also
  restore the terminal settings when they end. Previously, the terminal could remain in a mode that
  was set by a program in the VM.

- Full-screen programs are now displayed correctly in `scuro console`. Previously, Scuro removed
  some harmless control sequences that these programs use to draw the screen.

- A command in a VM now always stops when `scuro exec` is interrupted, for example with Ctrl-C.
  Previously, a command that did not read its input continued to run in the VM.

- Scuro no longer closes a connection after ten minutes if data moves in only one direction.
  Previously, this interrupted long downloads from sites with full access, port forwards,
  connections between VMs, `scuro exec` and `scuro cp`. A connection that was opened by a VM is
  still closed after ten minutes without any data.

- `scuro exec`, `scuro try`, `scuro ssh` and port forwards from the host now remain open for up to
  24 hours without data. Previously, Scuro closed them after ten minutes. This also stopped an image
  build in the isolated builder if one of its steps printed nothing for ten minutes.

- Scuro now identifies files that were written by a newer version. An older version can encounter
  such files after a downgrade. Previously, it reported them as damaged and, for a secret or a saved
  VM, recommended removing them, although the files were intact. Scuro now names the newer version
  as the cause and leaves the files unchanged, and `scuro rm` and `scuro secret rm` refuse to remove
  them. The files work again after an update of Scuro.

  `scuro ps -a`, `scuro secret ls`, `scuro report`, `scuro doctor` and the dashboard now list each
  saved VM and secret that Scuro cannot read. Previously, these entries were missing from the lists
  and appeared to be lost. Only the owner and root can read the reason. `scuro doctor` also reports
  unreadable host limits, because no VM can start in this case.

- The new guide [Compatibility and support](docs/compatibility.md) defines what remains stable after
  the first beta version: the commands, files and JSON fields that do not change, the process for
  removing one of them, and the functions that are supported or experimental.

- The help of each command now names the type of value that an option requires, such as
  `-hostname HOSTNAME` or `-memory MIB`. Previously, many options showed only the word `VALUE`.

- Shell completion now includes `scuro kernel build -install`, `scuro agent remove -dry-run` and
  `scuro help -all`.

- `scuro start`, `run`, `restart`, `create -start` and `clone -start` now fail with the error of
  QEMU if QEMU cannot run the VM. Previously, they reported a successful start although no VM was
  running. Scuro also deletes a vault or disk that was created for the failed start. If a VM stops
  immediately after a successful start, the command now reports this.

- The console log of a VM that was started with `-forget-on-stop` can now be read after the VM
  stops. Previously, Scuro refused this, because it deletes the definition of such a VM when it
  stops. The log is often the only way to find out why the VM stopped.

- `scuro forward -d` now waits until the port forward accepts connections, and fails if it cannot.
  Previously, `scuro forward -d -raw` reported success even if another program was already using the
  port.

- VMs whose vaults need an older `debian` image now still start after an image build. Previously,
  `scuro upgrade` installed a newer `debian` image, and the next image build started a temporary VM
  from it. Scuro does not start an older release of an image after a newer one was used, so the
  other VMs could not start until their vaults were upgraded. The temporary VM of a build no longer
  counts as a use of the newer image. Scuro now also deletes the copy of the `debian` image that
  each build left on the disk.

- `scuro image trust-local` can now add more image names to a signing key that the host already
  trusts. Previously, the command worked only once for each key, so the key could not be used for
  another image later.

- Scuro now saves how an image was built, so that the image can be built again later, for example
  with a newer kernel. This applies to the images that are supplied with Scuro and built in the
  isolated builder. For a custom image, `scuro build -remember` saves the recipe.
  `scuro image recipe show NAME` displays a recipe, and `scuro image recipe forget NAME` deletes it.
  In the JSON preview of a build, the field `saves_recipe` reports whether the build saves its
  recipe. [The saved recipe of an image](docs/images.md#the-saved-recipe-of-an-image) describes the
  contents.

- `scuro upgrade -image NAME` builds an image again from its saved recipe. Previously, an image kept
  its old kernel and guest agent until it was built again with all of its original options. The new
  image has the same packages as the old one, with the current kernel and guest agent.
  `-update-packages` also updates the packages. Scuro lists the changes and asks for confirmation
  before the build, and installs nothing if the image or its signing key changed after the review.
  In a Scuro source directory, the command still uses the saved recipe. Only `-root DIR` chooses
  the build file of that directory, which can contain other packages. `scuro upgrade -check`
  reports for each image whether Scuro can build it again, with the reason if it cannot. With
  `-json` and `-review DIGEST`, another program can present the changes for review and then start
  exactly this build. [Image rebuild](docs/upgrade.md#image-rebuild) describes the process.

- `scuro upgrade` no longer prints "Everything is up to date" if it could not compare a component,
  such as an imported disk or an image with an unreadable manifest. It now reports how many
  components were not compared, and `-json` has the number in the new field `unknown`.

- A VM on an x86-64 computer can now run programs for 64-bit ARM.
  `scuro build -arch arm64 workbench` builds an image with these programs, and the VM translates
  them while they run. No other software is required on the host. This function is experimental, and
  the programs run slower than on an ARM computer. The CPU kernel and the `debian` image on the host
  must be from this version or later. [Programs for ARM on an x86-64
  computer](docs/images.md#programs-for-arm-on-an-x86-64-computer) describes the requirements.

- `scuro image replace-key` replaces a signing key, for example after the private key was lost or
  may have been copied by someone else. Previously, a key could not be replaced without losing
  access to encrypted vaults, because each vault needs an image with a valid signature. The command
  creates a new key and uses it to sign the images, the older image builds that vaults need, and the
  volumes again. The host then stops trusting the old key. [Replace your signing
  key](docs/images.md#replace-your-signing-key) describes the process.

- Restoring a vault on another host now requires fewer steps. `scuro create -reuse-vault` and the
  New VM page of the dashboard no longer refuse a restored vault if the new host has no SSH key. The
  page then preselects **Create and Start** instead of **Create and Connect**, and displays a
  warning that SSH works only with a key that the vault accepts. If `sudo` does not need a password,
  the restore of an image build no longer asks for one. The guide now explains which SSH keys and
  which user name the restored VM accepts, because these come from the first host. [Back up a
  vault](docs/storage.md#back-up-a-vault) describes the process.

## v0.1.0-alpha.4

- Scuro now detects a stored credential in more responses. Some sites repeat the credential in a
  response, for example in an error message, so Scuro replaces it before the response reaches the
  VM. Previously, only an exact copy of the credential was detected. Scuro now also detects it in
  Base64, hexadecimal, percent-encoded and JSON-escaped text. Login user names, credentials shorter
  than 8 bytes and other encodings are not detected. A compressed response cannot be searched, so
  Scuro refuses it if the VM uses a credential for the site. [What the router does to
  responses](docs/secrets.md#what-the-router-does-to-responses) describes the limits.

- The dashboard has two new themes, Scuro Dark and Scuro Light. Scuro Dark is now the default in
  terminals with at least 256 colors. Previously, the dashboard used the colors of the terminal,
  which are still available in **Settings › Theme › Terminal**.

- The header of the dashboard now displays the path to the current page, such as Machines › Details,
  and the pages fit into narrower terminals. Short questions and results open in a window above the
  current page, so that the page remains visible. Long details of a VM, an image, a policy or a site
  can be scrolled to the end, and `<` and `>` open the previous or next VM.

- In the dashboard, Network Activity is now part of **Network**, and VM Protections is now part of
  **Access**. The filters of Network Activity can be combined, for example to list only the blocked
  connections of one VM. Allow Read-Only now presents the policy change for review before applying
  it.

- The dashboard now displays the CPU and memory limits for all VMs, marks the vaults that need an
  upgrade, and reports whether a backup was verified. The results of Doctor can be filtered to list
  only problems.

- `scuro doctor` no longer reports a missing `debootstrap` after a package installation, because
  only builds from the source code need this program. The tools that every image build needs,
  `mkfs.erofs` and `veritysetup`, are now a separate check.

- `scuro exec -max-bytes N` stops a command in a VM after it has printed more than N bytes, which
  prevents its output from filling the disk or the memory of the host. `scuro cp -max-mib` now also
  limits the file names and other metadata from the VM. Previously, it limited only the contents of
  the files.

- VMs shut down up to 2 seconds faster. Previously, Scuro always waited 2 seconds for the processes
  in the VM to exit, even if they had already exited. It now powers off the VM as soon as the last
  process exits.

  VMs also start faster. Their scratch disk is now created without a journal, which is not necessary
  for a disk that is deleted when the VM stops, and the hash of an unchanged kernel is no longer
  calculated at each start. `scuro ssh` and `scuro try` detect sooner that a VM is ready.

  Image builds in the isolated builder are faster, because the files of the image are copied fewer
  times. Network connections, `scuro exec` and `scuro cp` use less CPU time.

- A new recipe describes how to [test or patch a Git
  repository](docs/recipes.md#4-test-or-patch-a-git-repository-offline) in a VM without network
  access, and how to review the patch before applying it on the host. The recipe for a coding agent
  now also works after a package installation. Previously, it required the source code of Scuro to
  build the Workbench image.

- Images can now be built without the source code of Scuro and without build tools on the host.
  Previously, `scuro build` required a source checkout and installed the packages of the image
  directly on the host. The isolated builder now does this work in a temporary Debian VM. It
  supports the Base and Workbench images, and custom images that contain only Debian packages. Scuro
  checks the files from this VM, adds the guest agent, signs the image, and deletes the VM and its
  vault, even if the build is interrupted with Ctrl-C. The isolated builder is the default after a
  package installation, and `-backend builder` selects it on other hosts.

  The images include Debian security updates up to the date of the package snapshot, and the preview
  lists the two package archives of the build. `scuro version -json` lists this function as
  `image.build.builder`.

- `scuro build -backend builder -dry-run -json` checks a recipe without building it, and reports the
  policy of the temporary builder VM and the date of the Debian packages.

- The packages now contain the recipes of the Base and Workbench images, which previously required
  the source code. `scuro build -list -json` lists the recipes. `scuro build -dry-run -json`
  describes a build before it starts: the policy that it writes, the compression of the image, and
  whether the signing key is ready.

- Images from source builds can now be compressed with LZ4 or Zstandard, which reduces their disk
  space. Compression requires a guest kernel of this version and a `mkfs.erofs` that supports the
  format. Without them, Scuro builds an uncompressed image, as before.

- `scuro image key-status` reports whether the host trusts the signing key of the user for an image,
  and `scuro image trust-local` adds the key to the trusted keys of the host for the selected image
  names. Scuro starts an image only if the host trusts its key. Previously, an untrusted key was not
  reported until the VM failed to start. Both steps can now be completed before a build or an
  import. [Trust your local signing key](docs/images.md#trust-your-local-signing-key) describes the
  commands.
- Before Scuro signs an image from the isolated builder, it checks each file of the image, and
  refuses an image with unsafe files such as device nodes or setuid programs. The [rules for these
  files](internal/roottar/README.md) contain the complete list.

## v0.1.0-alpha.3

- `scuro net activity VM` lists the sites that a running VM connected to, and the connections that
  were blocked or failed, with the reason. Previously, only the most recent blocked connections were
  available. Scuro keeps this list in memory and does not write it to the disk. [Check which sites a
  VM uses](docs/running-vms.md#check-which-sites-a-vm-uses) describes the results.
- `scuro policy apply -allow-read HOST:PORT VM` gives a VM read-only access to one more site.
  Previously, this required a change to the policy file. The rule takes effect immediately and
  remains after a restart of the VM. Other changes in the saved policy that wait for the next start
  are kept. [Add one site](docs/policy.md#add-one-site) describes the command.
- In the dashboard, the new list Access › Network Activity replaces Refusals, which contained only
  blocked connections. The new list also contains successful connections, and the reason for each
  blocked or failed connection. The details of a blocked site have the action Allow Read-Only.
- `scuro control network` and `scuro control vms` can report their result as JSON with `-json`. If a
  change did not work for every VM, the result contains the state of each VM.
- `scuro limits set` limits the total number of vCPUs and the total amount of memory that all VMs on
  a host can use. Scuro refuses to start a VM that would exceed a limit. No limits are set by
  default. [Limits for all VMs](docs/policy.md#limits-for-all-vms) describes the command.
- `scuro clone -dry-run` displays the settings of a copy without creating it. A script can pass
  values from this preview to the clone command with `-definition` and `-base`, and Scuro then
  creates the copy only if the VM did not change after the preview. The guide now also states that a
  copy accepts the same public SSH keys as the original VM.
- `scuro cp -max-mib N` stops a copy from a VM when the files exceed N MiB in total. This prevents a
  VM from filling the disk of the host.
- Short network connections, `scuro exec` and `scuro cp` use less memory on the host.
- `scuro vault backup` can report its result as JSON. With `-id`, it saves a vault only if the vault
  has this ID, which prevents a backup of another vault with the same name. With `-with-image`, the
  backup now always includes the image build that the vault needs. If the command is interrupted
  with Ctrl-C, Scuro deletes the unfinished file.
- `scuro build -dry-run workbench` now works after a package installation. Previously, it required
  the source code. `scuro build` also displays the Debian release and the date of the packages in an
  image. The Scuro packages now install `erofs-utils`, which `scuro import-oci` needs.
- For a running VM, `scuro policy apply -dry-run` now lists the changes that take effect immediately
  separately from the changes that take effect at the next start.
- `scuro info` and the dashboard now report a failed TLS connection to a read-only site, and whether
  the problem is between Scuro and the site or between the VM and Scuro. Previously, they listed
  such a connection as successful. They also list HTTP requests that Scuro could not read.
- The journal of the daemon now contains the field `cause` for each failed connection, with a fixed
  value such as `port_not_in_rule` or `connect_failed`. Scripts can search for these values.
- A VM with a `verify` secret in its policy now keeps its network after a restart of the daemon.
  Such a VM checks the API keys of its clients itself. Previously, Scuro could not read the policy
  of such a VM after the restart, and `scuro policy show` printed a policy that Scuro refused.
- The JSON result of `scuro policy apply` now always contains the field `live_only`. The value
  `true` means that the running VM uses the change, but that Scuro could not save it for the next
  start.
- A signed package for 64-bit ARM is available for Debian, Ubuntu and Raspberry Pi OS, with a signed
  archive for other 64-bit ARM Linux systems. Previously, Scuro had to be installed from source on
  ARM. ARM support is still experimental. [ARM computers](docs/getting-started.md#arm-computers)
  describes the requirements.
- The installer of the archive now stops before it changes anything if the archive is for another
  processor architecture. The packages refuse a host whose kernel cannot limit the memory of a
  program, and explain how to enable this function.
- Scuro is now tested with the 64-bit Raspberry Pi OS on a Raspberry Pi 5. [ARM
  computers](docs/getting-started.md#arm-computers) describes the setup.

## v0.1.0-alpha.2

- The instructions for an installation from source now install the newest release. Previously, they
  installed the `main` branch, which can contain unfinished changes. In an installation from `main`,
  the version in `scuro version` ends in `-dev`.
- VMs without a GPU now run on 64-bit ARM Linux, for example on a Raspberry Pi 5 with Ubuntu 24.04.
  ARM support is experimental and requires an installation from source. GPUs and imported disks do
  not work on ARM. [ARM computers](docs/getting-started.md#arm-computers) describes the setup.
- Only the newest release receives security fixes. An upgrade to this release is necessary to get a
  fix.
- On WSL2, only one distribution can run Scuro at a time. If the daemon cannot start because another
  distribution already runs it, its journal now states this reason. [Windows with
  WSL2](docs/getting-started.md#windows-with-wsl2) describes the solution.
- A policy can now allow a VM to connect to any public site. Previously, a policy had to list each
  site. The rule is `"host": "*"` with `"access": "full"`, and
  `scuro policy new NAME -network web-full` creates a policy with this rule. Scuro displays a
  warning for such a policy, because programs in the VM can then send data to any public site. Full
  access is off by default, and does not include the local network, the host or other VMs.
  v0.1.0-alpha.1 refuses a policy with this rule.
- `scuro version -json` now lists the functions of the installed version in `capabilities`. Programs
  such as Scuro Desktop use this list to determine which functions are available.
- `scuro attest` now compares a VM with the image and the kernel that the VM was started with.
  Previously, it used the newest image and kernel on the host. It then reported an error for a
  correct VM if the image was replaced while the VM was running, or if the policy sets
  `boot.kernel`, as for a GPU VM.
- In a new Debian VM, `ssh` and Git over SSH now work if the policy allows the site on port 22.
  Previously, they failed because they tried to connect directly, and a VM can reach the network
  only through its proxy. [An older VM needs a
  setting](docs/debian.md#ssh-and-git-from-the-machine).
- `scuro attest` can report its result as JSON. `scuro image prune -dry-run` lists the images that
  would be removed without removing them, and can also report this as JSON.
- In a Debian VM, programs that are started through `scuro ssh` can now use the secrets in the
  policy of the VM. Scuro sets environment variables with placeholders for these secrets.
  Previously, only programs started with `scuro exec` had these variables.
- The clock of a VM is now corrected within a few seconds after the host was suspended or the VM was
  paused. Previously, the clock remained behind, which could cause TLS errors. This requires the new
  guest kernel and image, which `scuro upgrade` installs.
- The first start of a Debian VM is faster, because the installation writes to the disk less often.
  If the installation could not save all of its data, Scuro no longer treats it as complete.
- On WSL2, VMs now also start while another distribution is running. All distributions share the
  same device files, and another distribution could change the permissions of `/dev/kvm`, which
  prevented Scuro from using it.
- If QEMU cannot start a VM, `scuro logs` now displays the error of QEMU.
- New images use the Debian packages of 2026-12-27.
- `scuro logs -f` prints new lines of the console log until the VM stops. `scuro logs` also no
  longer fails for a long log that contains many characters such as `<`.
- Scuro now keeps each image build that an encrypted vault needs. A vault opens only with the image
  build that it was used with. Previously, `scuro upgrade`, `scuro build` and `scuro image rm` could
  delete this build, and the vault could then be opened only with a separate copy of the image. This
  also applies to a restored vault whose VM has not started yet. Scuro now stores one copy of each
  build. Previously, each start of such a VM added another copy.
- The guest kernels now include the Linux protections against processor vulnerabilities such as
  Spectre and Meltdown. In v0.1.0-alpha.1, these protections were missing, so a program in a VM
  could possibly read the memory of other programs in the same VM without root access. The host was
  not affected. `scuro upgrade` installs the new kernel for the existing images and VMs.
- `scuro vault restore` now works for large backups. Previously, it stopped with a `broken pipe`
  error if the restore took longer than 30 seconds. The backup files were not damaged and can be
  restored with this version. If Scuro refuses a restore, it now reports the reason.
- On Debian, `scuro import-oci`, `scuro build` and `scuro gpu setup` now find programs in
  `/usr/sbin`. On Debian, this directory is not in the `PATH` of a regular user, so these commands
  previously failed with the error that `veritysetup` was not found.
- `scuro vault rm -id ""` now fails, like `scuro disk rm -id ""`. Previously, it removed the vault
  without a check of its ID, for example if a variable in a script was empty.
- A power failure or a full disk during an installation no longer leaves empty files in
  `/etc/scuro`. If an earlier first installation left an empty release key, the next installation
  repairs it.
- An installation no longer restores the Scuro release keys if their directory in `/etc/scuro` was
  deleted. Root may have deleted the keys to stop the host from trusting them. The installer now
  stops and prints one command that restores the keys and one that continues without them.
- `scuro upgrade` now also replaces a locally built guest kernel that lacks the processor
  protections described above. Previously, it could not check such a kernel if its build directory
  was deleted or if kernel.org did not respond. The build of the new kernel can still require
  network access.
- `scuro vault upgrade -policy FILE NAME` now works for a vault without a saved VM, for example
  after a restore. Previously, such a vault could not be opened if another VM had already used a
  newer build of its image.
- `scuro info`, `scuro policy apply` and the dashboard now report which real secrets a VM or its
  guest agent holds. Previously, the dashboard stated for every secret that the VM holds only a
  placeholder. This is incorrect for a secret with `verify` and for a secret that the VM sends to
  another VM.
- If a policy accepts only specific image digests (`image.digests`), `scuro upgrade` now prints the
  digest of the new image, which must be added to the policy. It also explains how to upgrade an
  imported image.
- If VMs are running during an upgrade of the package, the upgrade stops and the installed version
  remains complete and usable. Previously, `apt` listed it as not fully installed until the next
  installation.
- After an installation that was interrupted by a power failure, no VM can start until the
  installation is complete. Previously, Scuro did not detect the missing files after a reboot, and
  VMs could run with a mix of old and new programs.
- If the installation of a package is not complete, `scuro start` and `scuro doctor` now report this
  and explain how to complete it.
- If Scuro cannot read the list of background forwards, `scuro forward ls`, `scuro report` and the
  dashboard now report the reason. Previously, they reported only `exit status 1`. They also report
  if only the addresses of the forwards are missing.
- On Fedora, `scuro doctor` and the installer now recommend the package `veritysetup`. Previously,
  they recommended `cryptsetup`, which does not contain this program on Fedora, so image builds and
  imports still failed. The RPM package now installs `veritysetup` automatically.
- `scuro doctor` and the installer now check whether the kernel can limit the memory, the CPU time
  and the number of processes of a VM. Previously, the root helper failed to start on a host without
  this support, and its error did not name the cause.
- If `ssh` cannot log in to the other host, `scuro peer add` now explains how to solve the problem.
- If the SSH server of a VM does not respond yet, `scuro ssh -check` now prints a warning instead of
  an error, because the VM may still be starting. The exit status is still 1.
- A user can no longer read the last console log of a removed VM that belonged to another user.
  Previously, this was possible by creating a new VM with the same name.
- `scuro console` is easier to leave. After Ctrl-], the key `q` now also works while Ctrl is still
  pressed. Alternatively, Enter followed by `~~.` closes the console, with or without an SSH
  session. The messages of the console describe both methods.

## v0.1.0-alpha.1

This is the first preview.

- Scuro can be installed from a Debian, RPM or Arch package, from an archive, or from source. The
  release includes the programs, a signed guest kernel for VMs without a GPU, and a signed Debian
  image.
- `scuro create -connect LABEL` creates a Debian VM and opens an SSH session in it. The VM stores
  its system and the files of the user in an encrypted vault, which is kept when the VM stops.
- VMs can be started, stopped, restarted, paused, resumed, renamed, cloned and removed. Scuro also
  copies files, runs commands in a VM, opens SSH sessions and forwards ports.
- Each VM has a policy. It sets the resources of the VM, the sites and other VMs that it can connect
  to, and the security features that it requires. A change to a policy can be reviewed before it is
  applied.
- `scuro try` runs a single task in a temporary VM and copies the result to the host.
- A project groups VMs and lists the allowed connections between them. Scuro checks that the
  policies of these VMs allow no other connections.
- Credentials stay on the host. Scuro adds a credential to the HTTPS requests of a VM, so programs
  in the VM can use it without access to the credential itself.
- A vault can be backed up, and the backup can be verified and restored.
- `scuro upgrade` updates the guest kernels, images, GPU driver and VMs of a host.
  `scuro upgrade -check` lists the outdated parts without changing them.
- Scuro builds and signs custom images, and imports container images and the disks of existing VMs.
- The terminal dashboard covers the same tasks as the command line. AI agents can use Scuro through
  its MCP server, with limits that are set by the user.
- Scuro combines classical and post-quantum algorithms to protect its network connections,
  signatures and vault backups. The [security model](docs/security.md) describes the details.

Known limits:

- Peers, WSL2, GPU passthrough and `scuro agent install` are experimental.
- GPU passthrough requires an NVIDIA GPU of the Turing generation (GTX 16, RTX 20) or newer. VMs
  without a GPU run on any supported host.
- The host must be an x86-64 Linux system with systemd. macOS and ARM are not supported.
- The root user of the host can read the memory, keys and data of every VM.

The guide contains a [list of features and use cases](docs/features.md) and the
[installation instructions](docs/getting-started.md).
