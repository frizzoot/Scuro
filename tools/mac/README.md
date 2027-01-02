# Tests of VMs on a Mac

Scuro cannot run VMs on a Mac. These tests find out if it can, for the decision in
[Native macOS engine feasibility](../../docs/design/macos-engine.md). They need a Mac with
Apple Silicon that can run VMs, for a few hours. A VM in the cloud that runs macOS cannot do this.

There are two parts, and each one is useful without the other:

| Part | Question | Mac |
|---|---|---|
| [1. Apple's framework](#1-apples-framework) | Can the signed images of Scuro run with the Virtualization framework, without Linux on the host? | M1 or newer, macOS 14 or newer |
| [2. Linux in a VM](#2-linux-in-a-vm) | Can all of Scuro run in a Linux VM on the Mac? | M3 or newer, macOS 15 or newer |

`scuro-vz` starts one VM and has no other task. `mac` checks the image as the helper of Scuro does,
starts `scuro-vz` and uses the router of Scuro. So these tests check the real router, secure channel, guest agent
and image. Only the part that starts the VM is new.

## Before you have the Mac

Do this on a 64-bit ARM computer with Scuro, such as a Raspberry Pi 5.

1. Build the image, if `scuro image ls` does not show it:

   ```sh
   scuro build workbench
   ```

2. Pack the image and the public keys:

   ```sh
   sudo tar -C /var/lib/scuro/images -cf workbench.tar workbench
   sudo tar -C /etc/scuro -cf image-keys.tar image-keys
   ```

3. Build a second kernel. The signed kernel has no driver for the console of this framework, so a VM that
   does not start gives no reason. The second kernel shows its messages. From the top of a checkout:

   ```sh
   cp -r . /tmp/scuro-console
   echo CONFIG_VIRTIO_CONSOLE=y >> /tmp/scuro-console/images/kernel/arm64.config
   SCURO_KERNEL_DIR=/tmp/console-kernel sh /tmp/scuro-console/images/kernel/build-kernel.sh cpu
   ```

   The kernel is `/tmp/console-kernel/vmlinuz-cpu`. Nothing signs it, and it is only for these tests.

4. Copy these three files to the Mac. None of them is secret. Never copy a private key to a rented Mac.

## 1. Apple's framework

1. Look at the Mac. `kern.hv_support` must be 1. Without the command line tools of Xcode,
   `xcode-select --install` installs them. Install the Go version of `go.mod` from go.dev.

   ```sh
   sw_vers
   sysctl hw.model machdep.cpu.brand_string kern.hv_support
   ```

2. Make the programs, from the top of a checkout:

   ```sh
   make mac-vm
   ```

   `bin/mac` then has `mac`, `scuro-vz` and `scuro-vz-sandboxed`. The last one runs in the App Sandbox without the
   right to use a network. It can read and write only in `/private/tmp/scuro-mac`, so keep that path.

3. Unpack the image and the keys:

   ```sh
   mkdir -p /private/tmp/scuro-mac/images
   tar -C /private/tmp/scuro-mac/images -xf workbench.tar
   tar -C /private/tmp/scuro-mac -xf image-keys.tar
   chmod -R go-w /private/tmp/scuro-mac
   ```

4. Run all tests, first without the sandbox. They take a few minutes:

   ```sh
   for program in scuro-vz scuro-vz-sandboxed; do
     bin/mac/mac -program "$PWD/bin/mac/$program" -images /private/tmp/scuro-mac/images \
       -keys /private/tmp/scuro-mac/image-keys -report "$HOME/$program.json"
   done
   ```

5. If the test Start fails, run step 4 again with the second kernel: add
   `-kernel FILE -console hvc0`. Keep both reports. A result with this kernel is for another
   configuration, and does not say that the signed image works.

6. Copy the reports and their `.log` files from the Mac. They have the version and the model of the Mac, the hashes of the image
   and its kernel, and no name or address of yours.

| Test | What must happen |
|---|---|
| Start | The guest program connects, gets its key checked and runs a command. The output has `aarch64` |
| Root and scratch disk | The root is read-only EROFS behind its checksums. The scratch disk is encrypted |
| Clock | Less than 5 seconds from the clock of the Mac |
| No network device | The VM has only `lo` |
| Large input and output | 64 MiB arrive without a change. The detail has the speed |
| Read-only site, Other site | The router allows a page of `deb.debian.org`, and refuses an upload and another site |
| Pause and resume | A paused VM answers nothing. Later it works again. The detail shows how far its clock is behind |
| Second VM, Two VMs stay apart | Each command runs in the VM that it is for, also with many at the same time |
| Clean stop | The guest stops itself. A command that ran in it ends. After that, a connection to the CID of this VM fails |
| New start of the same VM | The VM has another CID and key, and an empty scratch disk. No command for the old VM reaches the new VM |
| Forced stop | The framework ends the VM |
| Sandbox of scuro-vz | The sandboxed one cannot open a connection, and all other tests give the same results |

Three tests cannot fail or pass. They only record facts that the design needs. Their result is `note`:

| Test | Question |
|---|---|
| Power button | Does `requestStop` stop a Linux guest? Scuro does not need it: the router asks the guest program |
| End of scuro-vz | How long does the process of the VM stay when `scuro-vz` is killed? Longer than 30 seconds is a failure. With "0 processes of its own", the test did not find the process and says nothing |
| Changed root | The guest panics and asks for a reset. Does the VM end, and does the framework say why? |

`make check` runs the same tests with a simulated VM on each computer. The tests also run on a Mac of GitHub. There,
they also check the parts of the real `scuro-vz` that work without a VM.

These tests already found one problem. When one process passes a connection to another, macOS can lose the connection if
the sender closes its copy too early. So `scuro-vz` keeps its copy until the other process confirms the connection.

### What these tests leave out

- A second protection that limits the network access of the router, such as a Network Extension content filter. It needs
  an account at Apple, a signed app and a person at the screen.
- Developer ID signatures, notarization, installation, launchd, updates and removal.
- Sleep of the Mac. Try it by hand if the Mac is next to you.
- Vaults, the virtual TPM and image builds. See the decision in
  [Native macOS engine feasibility](../../docs/design/macos-engine.md#vaults-and-image-builds).

## 2. Linux in a VM

Here Linux runs in a VM on the Mac, and all parts of Scuro run in this Linux VM. The VMs of Scuro then run inside the
Linux VM.
The steps use [Lima](https://lima-vm.io), which starts the Linux VM with Apple's framework.

1. Make a Debian VM and go into it:

   ```sh
   brew install lima
   limactl start --name=scuro --vm-type=vz --nested-virt --mount-none --cpus=4 --memory=8 --disk=60 template:debian-13
   limactl shell scuro
   ```

2. Check KVM. `/dev/kvm` must exist. It is not enough on its own:

   ```sh
   uname -r; ls -l /dev/kvm; sudo modprobe vhost_vsock && ls -l /dev/vhost-vsock
   ```

   If the module is missing, install `linux-image-arm64`, restart the VM and check again. The kernel for clouds has
   fewer modules.

3. Install the ARM package of Scuro as [Getting started](../../docs/getting-started.md) says, and run `scuro doctor`.

4. Run the check of a real host, from a checkout in the VM. It takes about 30 minutes:

   ```sh
   sh tools/check/hardware-check.sh -backup -host
   ```

5. Stop the Linux VM with `limactl stop scuro`, start it again, and start the Debian VM of Scuro with its vault again.

6. Put the Mac to sleep for some minutes while a VM of Scuro runs. Then check `scuro ps`, the clock in
   the VM, and a new command.

7. Build an image: `scuro build workbench`.

If VMs of Scuro hang after some time, give the kernel of the Linux VM the option
`kvm-arm.vgic_v3_group1_trap=1`, restart it, and repeat. A
[fault of the M3](https://forum.proxmox.com/threads/proxmox-mac-mini-cluster-nested-virt-bug-workaround.187835/)
with the interrupts of a VM inside a VM is known. Write down if the option was necessary.

| Check | What must happen | If it fails |
|---|---|---|
| A VM of Scuro starts and runs commands | The same results as on a Raspberry Pi 5 | No use on a Mac |
| vsock | `scuro doctor` finds it. The Linux VM has its own vsock to the Mac at the same time | No use on a Mac |
| Limits, services and firewall | `hardware-check.sh -host` passes | No use on a Mac |
| Kernel selection and measured boot | `scuro attest` passes | No vaults |
| Vault, backup and restore | `hardware-check.sh -backup` passes. The vault opens after a restart of the Linux VM | No vaults |
| Image build | The build ends, and its image starts | Images come from another computer |
| Sleep | The VMs go on, and their clock is right after a minute | A note in the documentation |
| Cost | Write down the time of a start, the memory of the Linux VM on the Mac with no VM of Scuro, and the battery in one hour | A note in the documentation |

These questions are about the design, and a test does not answer them:

- Who updates the Linux VM, and who repairs it if it does not start?
- Its disk is a file of the user of the Mac. FileVault protects it when the Mac is off, and nothing protects it from
  other programs of the user.
- A copy of that file is a copy of the whole host, with its virtual TPMs, its keys and its records of the lowest allowed
  image releases. If somebody puts an old copy back, all of these have their old state again, and Scuro in the VM cannot
  notice it.
- Backups of vaults must leave the Linux VM, or they are lost with it.
