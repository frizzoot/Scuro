# Hardening

At startup, Scuro applies separate restrictions to the native workload, its QEMU process and the services on the host. Each layer limits what the layer inside it can access.

## Inside the guest

For a native workload, the guest agent (PID 1) sets the restrictions in the table before
it starts the program.

On a [Debian machine](debian.md), the guest agent starts `sshd` as root on the writable
system in the vault. SSH users can become root in the machine with `sudo`. Commands that
the policy permits through `network.host_exec` run as root. The VM, QEMU sandbox,
router policy and kernel module lock still apply.

| Layer | What the workload gets |
|---|---|
| User | The IDs from `workload.json`, never root. No extra groups |
| `no_new_privs` | Set, so a setuid program or a file capability in the image gives it no more rights |
| Capabilities | Every set empty, including the bounding set, so even a process that became uid 0 could not gain one |
| `/tmp`, `/run`, `/dev/shm` | tmpfs with `noexec,nosuid,nodev`: nothing written there can run |
| `/proc` | `hidepid=invisible`, `noexec,nosuid,nodev` |
| `/sys` | Read-only |
| Volumes | Read-only, dm-verity, `noexec,nosuid,nodev` |
| `/scratch` | Writable, `nosuid,nodev` (programs may run from it, such as a build output), encrypted by default ([storage](storage.md#scratch-disk)) |
| Kernel modules | Loading switched off before the workload starts |

The guest agent checks the result right after the workload starts and writes it to the console:

```
scuro-agent: workload hardened: NoNewPrivs=1 CapInh=0000000000000000 CapPrm=0000000000000000 CapEff=0000000000000000 ...
```

If the checks fail, the guest agent kills the workload and powers the VM off. See it with `scuro logs NAME`. The guest agent keeps
the privileges it needs to run the VM because it restricts one locked thread and starts the workload from that thread.

## Around the guest: the QEMU sandbox

QEMU is the largest program between a guest and the host. If a guest gets control of QEMU, the sandbox limits what it
can do on the host. QEMU runs as its own per-VM user with a seccomp filter, in its own mount, PID, IPC and network namespaces, and
sees only this:

| Path inside | What it is | Access |
|---|---|---|
| `/usr`, `/bin`, `/lib*` | The host's `/usr`: QEMU, libraries, firmware | Read-only |
| `/etc/ld.so.cache` | Host library cache, when present | Read-only |
| `/dev` | null, zero, full, random, urandom, kvm and this VM's `/dev/vfio` group | Device access |
| `/proc` | QEMU's own PID namespace | Process entries only |
| `/sys` | Only for GPU VMs, because VFIO reads it | Read-only |
| `/vm/kernel`, `/vm/root.img`, `/vm/vol0.img` | This VM's signed files | Read-only |
| `/vm/scratch.raw`, `/vm/console.log` | This VM's scratch disk and console | Read-write |
| `/run/vm` | This VM's run directory (control socket) | Read-write |

The rest of `/etc`, `/home`, `/var`, other VMs' files and other host processes are
absent. Scuro detaches the host root with `pivot_root`. QEMU keeps no capabilities and cannot gain any. If any step of the
setup fails, the VM does not start, and the reason is in `/var/log/scuro/NAME.qemu.log`.

Speed is unchanged: the disks are bind-mounted files, so `cache=none` and native AIO still reach the device directly,
and VFIO maps the same GPU memory.

QEMU must be installed under `/usr`, as every distribution package is. To turn the sandbox off (not recommended), add
`-insecure-no-qemu-sandbox` to the root helper's `ExecStart` line. The root helper then logs a warning at start, and each `vm
started` log line says `qemu_sandbox=false`.

QEMU runs in an empty network namespace. It has no network card, host interface, address, or route.
So QEMU cannot reach the host network or the services on the host.
The root helper opens the vsock device for the guest link and gives QEMU only the open
descriptor. The kernel ties that device to the network namespace of the process that opens it, and
current systemd versions isolate vsock per namespace. The control sockets of QEMU are files.

Not covered yet: the per-VM user is a real host user, not a user-namespace mapping.

## The host services

Two services run on the host, and each is confined by its systemd unit on top of what the code checks.

| Service | Runs as | Confinement |
|---|---|---|
| `scuro-helper` | root | `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome`, `PrivateTmp`, no kernel module, log, clock or hostname changes, only Unix sockets |
| `scuro` (daemon and router) | the `scuro` user | The same, plus no capabilities, only Unix, IP, vsock and Netlink sockets, no namespaces, no writable-and-executable memory, and a system-call allowlist |

The daemon uses Netlink (`AF_NETLINK`) to read host interface addresses.

If the filter blocks a system call, the call returns an error. The process continues to run.
The filter limits which system calls a compromised daemon can use.

An `ExecStart` setting in `/etc/systemd/system/scuro.service.d/` overrides the unit's start command.
It can hide later changes, including installation options such as `SCURO_PEERS`.
Run `systemctl cat scuro` to see the files in effect.

If the router has an internal error (a Go panic) in the stream of one guest, only that stream closes. The daemon logs the error and continues, so
one bad stream does not stop every VM's network (look for "panic while handling a guest stream" in `journalctl -u
scuro`). If the daemon or the root helper stops, no VM has a network connection.

## Router limits

The policy router limits the connections of each VM. It counts a connection as soon as it knows the VM, before the TLS
handshake:

| Resource | Whole router | Per VM |
|---|---|---|
| Open streams | 1024 | 256 |
| Authentications and enrollments at once | 64 | 8 |

Connections over the limit are closed immediately, with no waiting queue, and the log reports them at most every 30
seconds. These limits do not divide the capacity between VMs: several hostile VMs together can still use all streams of
the router. Responses have limits too. The status line and the headers of a response can have at most 64 KiB and must
arrive within 60 seconds. Otherwise the VM gets the status 502. The log does not show the headers, because they can have
credentials. The body of a response has no such limit. Only the byte and rate limits apply to it ([policy](policy.md#speed-and-data-limits)).
