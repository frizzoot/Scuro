# The Debian machine

The Debian machine is a Debian VM with an encrypted vault. Connect to it over SSH. Use `apt` to install packages inside the guest. The vault keeps installed packages and files between runs. Scuro manages the VM, policy, and vault.

The [distribution packages](getting-started.md#quick-start-from-a-package) and [standalone archive](getting-started.md#quick-start-from-the-archive) include the signed `debian` bootstrap image and its policy. The [source installer](getting-started.md#quick-start-from-source) builds the image locally. Use an SSH key on the host. If you need a key, run `ssh-keygen -t ed25519`.

```sh
scuro create -connect Debian
```

Scuro waits while the machine starts and shows its latest console line, then logs in. First
boot installs Debian and takes several minutes. Later starts use the system in the vault.
`scuro logs Debian` shows the whole console. To create and start the VM without logging in,
use `scuro create -start Debian`, then `scuro ssh Debian` when you want a session.

What stays and what goes:

- **Disconnect** (`exit`, or Ctrl-D): ends the SSH session. The VM keeps running.
- **Stop** (`scuro stop Debian`): shuts the VM down. The encrypted vault keeps the Debian
  system, the packages and your files. The scratch disk is cleared.
- **Remove** (`scuro rm Debian`): removes the saved VM. The vault stays on the host until you
  remove it with `scuro vault rm debian`.

In the dashboard, click **New** on **Machines** or press `n`. The form comes filled in: the
`debian` image, its saved policy, and a free label and hostname. Change any setting, then
choose **Create and Connect** (`c`) to log in at once, or **Create and Start** (`y`) to follow
the console. On Machines, `o` opens a terminal on a running VM, or starts a stopped one and
then logs in.

To rebuild the image from a checkout, run `scuro build -y debian`. It keeps the existing
`debian` policy.

## How it works

The image contains the tools to install Debian. On first start, the guest agent downloads the packages in the image's signed list.
It checks the size and checksum of each package against that list. It installs the packages into the [vault](storage.md#vaults).
The vault keeps the Debian system and packages that you install with `apt` across restarts.

The list is part of the signed image, so a mirror cannot change what gets installed. The downloads go through the
router, and the policy has to allow the software sources (`policy new -network debian` writes those rules:
`deb.debian.org` and `snapshot.debian.org`, read-only).

Programs reach the network through the guest agent's proxies. The machine sets the proxy variables, and points the common
clients (curl, Python requests, Git, Cargo) at its CA bundle, for login shells and for commands that
`scuro ssh NAME COMMAND` runs.

### SSH and Git from the machine

`ssh`, `scp` and Git over SSH go through the same proxy, if the policy allows the site on port 22. For example,
`-allow-full github.com:22` or `-network web-full`. The settings are in `/etc/ssh/ssh_config.d/50-scuro.conf`.

A machine that was installed with Scuro v0.1.0-alpha.1 does not have this file, because its system is in its vault. Add
the same setting there, once. `ssh` uses the first value that it finds, so settings of your own in `~/.ssh/config` for
one site stay valid:

```sh
sudo apt install netcat-openbsd
printf 'Host * !localhost !127.0.0.1 !::1\n  ProxyCommand nc -X connect -x 127.0.0.1:3128 %%h %%p\n' | sudo tee /etc/ssh/ssh_config.d/50-scuro.conf
```

## The account

The machine has an account with your user name on the host. It has no password and uses `sudo` without one. You log in
with `scuro ssh NAME` and your own SSH key: Scuro sends the public keys in `~/.ssh` (the default key names, and the
key `scuro ssh -setup` names) when you start the machine. The SSH server accepts only keys and only connections that
come from the host through Scuro. Nothing else can reach it.

Hostname, `/etc/hosts` and the account are made on the first start. Later changes to your keys apply when you start a
new Debian machine. For an installed Debian machine, add keys to `~/.ssh/authorized_keys` inside the guest.

If no usable key/account was supplied on first start, the console explains why. For recovery, enable
`network.host_exec` in this machine's policy and apply it, then use `scuro exec` to administer the guest and add your
public key. You can turn host exec off again afterward. It grants root administration while enabled.

### Stored secrets in a session

The placeholder of a [stored secret](secrets.md#let-a-vm-use-a-secret) is in its variable in the sessions of
`scuro ssh` too, so a program can use the secret without a setting. `sudo` leaves the variable out, unless you use
`sudo -E`. The real value of a `verify` rule is not in the sessions, because each program there could read it. Only the
initial process (`sshd`) and `scuro exec` have it.

## Updating and restarting

`sudo apt update && sudo apt upgrade` works as on any Debian machine, through the policy's software sources. The
machine has no kernel of its own: the guest kernel is Scuro's, and `apt` is told not to install one.

The Scuro guest agent remains PID 1. The Debian machine starts without systemd. Tools can be installed with apt, but services that depend on
systemd need to be started and supervised explicitly. The machine runs sshd as its initial foreground program.

`sudo reboot` restarts the machine: Scuro starts the VM again from its saved policy, as `scuro restart` does. `sudo
poweroff` stops it. A machine can request at most one restart per boot.

## A GPU

A policy can give the machine a GPU, the GPU kernel and a signed driver, with no other image. See [GPU in the Debian
machine](gpu.md#one-time-setup); `scuro gpu setup` writes the `debian-gpu` policy.

## Disk space

The machine's system and your files share the vault. Give it more room by raising `resources.vault_mib` in the policy
and starting the machine again. The vault grows by that much and the file system grows with it. A vault never shrinks.
See [storage](storage.md).

## What this machine is not

The signed `debian` bootstrap image is in the `native` tier. Scuro uses dm-verity
to verify the bootstrap filesystem. The guest agent loads permitted modules and sets `kernel.modules_disabled=1`
before switching to the writable root in the encrypted vault. With a virtual TPM, boot
measurements cover the kernel, guest agent and bootstrap before `sshd` starts. A quote does
not attest to the current contents of the vault.

KVM isolates the VM. The host runs QEMU under a dedicated user in a sandbox with namespaces
and seccomp. The VM has no virtual network card. The policy router mediates traffic, and
the host firewall still applies. The router can supply HTTPS credentials on the host.

Inside Debian you can become root with `sudo`. Scuro does not apply the native workload's
user restrictions, empty capability sets or `no_new_privs` to your programs. Guest root
can access the TPM device and the guest agent's memory, including keys. For this reason the
guest agent rejects caller-side VM-to-VM credential swap. Choose a [native workload](architecture.md#guest-profiles)
when the program must be isolated from the guest agent.

If the policy enables `network.host_exec`, `scuro exec` administers this system as root and `scuro cp` can transfer
its files through the guest agent. Keep that setting off if access should go through SSH accounts instead. Attached
read-only data volumes remain available at their policy mountpoints after the root switch. The vault is the writable
root and is reported as the machine's vault usage.

Updating the image (a new release of `debian`) means that the vault of an existing machine must be
upgraded first: see [Upgrade a vault for a new image or settings](storage.md#upgrade-a-vault-for-a-new-image-or-settings).
