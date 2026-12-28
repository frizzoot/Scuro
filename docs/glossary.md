# Terms

These terms appear in Scuro commands, policies, and the terminal dashboard.

| Term | Meaning |
|---|---|
| **Sandbox** | A VM and the policy and protections that govern its access and operation |
| **VM** | One KVM microVM with a label, a hostname, a policy, and a separate QEMU process |
| **Label** | The name people see for a VM, such as `Customer Portal`. It can have spaces and capitals, and `scuro rename` changes it. |
| **Hostname** | The technical name of a VM, such as `customer-portal`, made from its first label. Policies, routes, projects, storage and scripts use it, and it never changes. The VM's address is `HOSTNAME.scuro`. |
| **KVM** | The Linux kernel facility that uses hardware virtualization to isolate VMs. |
| **QEMU** | The program that runs each Scuro VM in a separate host process. |
| **Guest** | The operating system running inside a VM |
| **Native guest** | A VM that uses Scuro's kernel, its guest agent and a verified workload or bootstrap image |
| **Native workload** | A program running as an unprivileged user, separate from the guest agent, with a verified read-only root |
| **Debian machine** | A native guest that boots the signed `debian` bootstrap image (`native` tier). Its workload specifies `root: vault`. You can administer the writable system in the encrypted vault with `sudo`. |
| **Imported VM** | A guest that boots its own kernel and init, with or without the guest agent |
| **Guest agent** | `scuro-agent`, the Scuro program that runs as PID 1 in a native guest |
| **AI agent** | A program on the host, such as Claude Code or Codex CLI, that uses a model and can use Scuro tools. |
| **Workload** | The program the guest agent starts according to the image’s workload description |
| **Daemon** | The `scuro daemon` service. It runs as the `scuro` user and manages VM state, VM owners, and active policies. |
| **Policy router** | The part of the daemon that checks the VM policy before it allows a network connection. |
| **Root helper** | The `scuro-helper` service. It runs as root and prepares VM resources. |
| **Project** | A group of VMs and a list of the routes between them that are allowed. Its `scuro.json` names the members and lists the routes. It holds no policies: a check compares each member's policy with the list. |
| **Policy** | A JSON file that defines a VM’s resources, access, and required protections. |
| **Secret** | A credential record in the host secret store. The types are General, API key, and Login. |
| **Vault** | Persistent storage. Scuro encrypts it by default and can seal its key to the VM’s boot measurements. For the Debian machine, it contains the root filesystem. |
| **Private recovery key** | The file `identity.key` that `scuro vault keygen` writes. It restores a vault backup. Keep it apart from the backup. The flag `-identity` names it. |
| **Public recovery key** | The file `recipient.pub` from the same command. A backup is made for it, and only the matching private recovery key can restore it. The flag `-recipient-file` names it. |
| **Scratch** | A temporary disk at `/scratch`. Scuro encrypts it by default and discards it after the run. |
| **Volume** | A signed, read-only data disk (`/models`, `/data`, `/driver`) |
| **Image** | The starting files for a VM. A native workload keeps its verified root. A bootstrap image such as `debian` installs a writable system in the vault on first start. |
| **Kernel** | One of two signed guest kernels, `cpu` and `gpu`. They are not the host's kernel |
| **vsock** | The Linux socket family for communication between the host and guest. Scuro labels it `vSock` in command output. |
| **Virtual TPM** | A software device that records boot measurements and can protect a vault key. The host runs it. |
| **Peer** | Another Scuro host that you paired with |

States use the same words everywhere: see [reading the output](cli.md#reading-the-output).

Default names (kernels, image, policy, keys): [Getting started](getting-started.md#default-names).

**Hybrid key exchange.** A way to combine two key exchange algorithms to
create a session key. Scuro combines X25519 and the post-quantum ML-KEM-768
algorithm on its authenticated channels.

**Hybrid signature.** Two signatures from the same publisher that Scuro
requires together. Scuro uses Ed25519 and the post-quantum ML-DSA-65 algorithm
for release checksums, images, kernels, and read-only volumes.

**X-Wing.** A hybrid public-key mechanism that combines X25519 and ML-KEM-768.
Scuro uses it to protect vault recovery data.

[Post-quantum protections](security.md#post-quantum-protections)
