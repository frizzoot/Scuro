# Policy

A policy is a JSON file that tells Scuro which resources and protections a VM needs and what it can access. Use it to set CPU and memory limits, select storage and devices, restrict which images can boot, and specify which credentials the VM can use.

Network rules set which destinations the VM can reach and which connections it can accept. The policy router denies connections unless a matching rule allows them. Each egress rule must set `access`. In this example, the VM has full access to `api.example.com` and read-only access to `*.pypi.org`.

```json
{
  "version": 1,
  "name": "agent-box",
  "image": { "min_tier": "native" },
  "resources": { "vcpus": 2, "memory_mib": 256, "scratch_mib": 1024 },
  "gpu": { "mode": "none" },
  "network": {
    "egress": [
      { "host": "api.example.com", "ports": [443], "access": "full" },
      { "host": "*.pypi.org", "ports": [443], "access": "read_only" }
    ],
    "routes": [ { "to": "model-server", "port": 8080 } ],
    "connect_rate": { "per_second": 10, "burst": 20 }
  }
}
```

The policy parser rejects input that does not meet the following requirements.

- Use only known fields. Use each key once.
- Use lowercase `snake_case` keys. Give each field a value other than `null`.
- Use a maximum nesting depth of 8 and a maximum file size of 64 KiB.
- End the file after the JSON content.

Run `scuro policy check FILE` to see the errors.

## Start from a preset

```sh
scuro policy new NAME -o NAME.json                       # no internet access
scuro policy new NAME -network web-read -o NAME.json     # any public site, read only
scuro policy new NAME -network web-full -o NAME.json     # full Internet: any public site, uploads too
scuro policy new NAME -allow-read packages.example.org:443 -o NAME.json  # the named host, read only
scuro policy new NAME -allow-full api.example.com:443 -o NAME.json       # full access to the named host
scuro policy new NAME -network debian -o NAME.json       # Debian software sources only, download-only
scuro policy show NAME.json                              # what it allows, in plain words
scuro policy save NAME NAME.json                         # the current policy of an existing VM
```

`policy new` writes an ordinary file that you can edit, and never overwrites one.
`policy save` writes the policy of an existing VM, for a backup or another host. Its
`image.name` names the VM's image, so `scuro create -from FILE` makes the same VM.
Every Internet rule states its access. `-allow-read` gives a named host read-only access, and
`-allow-full` gives full access (uploads too) to a host or address range and its ports. Both can be
added to `web-read`, `web-full` or `debian`, and both can be repeated. `-network none` takes no rules. Read only means the router inspects
HTTPS and permits GET, HEAD and OPTIONS. A GET request can still carry data, and some clients that
pin certificates fail. See [read-only egress](#read-only-egress).

`policy show` lists what the VM can reach, what it can call and serve, its secrets, and any
protection the file turns off. Anything it does not list is blocked. Each Internet row starts with
the access level and the ports, then the destination. **Image Rule** is the weakest image the
policy accepts. **Images** lists the exact images that it accepts, or says that any image that
meets the rule can start. A file says what is required: check the image itself with
`scuro image ls`. A **Secrets** row says which environment variable gets a placeholder and where the
real value goes, or which variable gets the real value (`verify`).

Saved policies are found by name (`scuro create -from NAME`) in `$SCURO_POLICY_PATH`
(colon-separated), then `~/.config/scuro/policies`, then `/etc/scuro/policies`. The current
directory is never searched.

## Full Internet

A development VM often needs more than a list of sites. `-network web-full` writes one rule that
allows full access to any public site on ports 22, 80 and 443. Port 22 is for Git over SSH.
In a Debian VM, `ssh` and `git` use it without a setting ([details](debian.md#ssh-and-git-from-the-machine)).
`-allow-full '*:PORT'` adds the rule for another port:

```json
"egress": [
  { "host": "*", "ports": [22, 80, 443], "access": "full" }
]
```

It is never a default, and no supplied policy uses it. `policy show`, the preview of a change, the
start summary, the dashboard and the report say it in the same words: **Full Internet. This VM
can send data to any site.**

- **What you give up.** Control over where data goes. A program in the VM can send out everything
  that it can read there.
- **What it does not open.** The local network, this host, other VMs, cloud metadata addresses, UDP,
  DNS ports, and addresses without a name. A public name that points to a private address is refused.
- **What stays as it is.** Every other rule of the policy: `host_services`, `routes`, `listen`, and
  `egress` rules for an address range, such as one of your local network. What these rules allow
  stays allowed, so read them too. Disk encryption, measured boot, the secure channel and the
  limits also stay as the policy sets them.
- **Stored secrets.** The router still adds the real value of a [stored secret](secrets.md) only to
  requests to the sites named for it, and the VM sees a placeholder. A program in the VM can still
  use that access at those sites.
- **Credentials in the VM.** A program can send out every real password, key or token that is in the
  VM. That includes a login that you make there, a file that you copy in, and a stored secret with
  `verify`. The real value of a secret [for another VM](secrets.md#between-vms) is in the guest agent,
  where root in the VM can read it.
- **Read-only rules.** If a full rule and a read-only rule are for the same site, Scuro uses the full
  rule. So a read-only rule for one site has no effect on the ports of the `*` rule.
- **Programs.** They use the proxy that the VM sets, as with any rule. A program that ignores it,
  `ping` and everything over UDP do not work.

An AI agent that may start VMs with [`scuro mcp`](agents.md#the-mcp-server) can start one from any
saved policy, also from one with full Internet. Limit the names with `-policy`.

Scuro v0.1.0-alpha.1 refuses a policy with this rule.

## How VMs reach each other

A VM reaches another at `NAME.scuro`, through its local proxy. Both policies must allow this: the
`routes` of the first VM and the `listen` of the other VM. A `listen` rule whose `from` includes `host`
also lets `scuro forward`, `scuro ssh` and `scuro cp` reach that port from this machine
(`forward` with a key made for that run). `host` is reserved and cannot be a VM's name.
To reach VMs on other machines, see [peers](peers.md).

For example, an application VM `web` calls a database VM `db` on port 5432. A client that
ignores proxy settings, such as a database driver, connects to a port on its own loopback
address, which `local_ports` leads to the other VM:

```json
"network": {
  "routes":      [ { "to": "db", "port": 5432 } ],
  "local_ports": [ { "local": 15432, "to": "db", "port": 5432 } ]
}
```

```json
"network": {
  "listen": [ { "port": 5432, "from": ["web"] } ]
}
```

The first block is in `web.json`, the second in `db.json`. Set the client in `web` to
`127.0.0.1:15432`. Both VMs also need the same end-to-end setting. The policies give no database
and no storage. Plan the data on a [vault](storage.md#vaults). Use `-allow-read` or
`-allow-full` for internet hosts. Only `-allow-full` also accepts CIDR ranges. Use routes for VM names.

### Check the routes before a VM starts

The names must match on both sides. `scuro policy check` checks one file at a time, so a VM
renamed to `web-2`, or a VM that `scuro try` names `web-try-XXXXXX`, passes that check and
`db` still refuses it. `scuro policy routes` reads several files together and compares both ends
of each route. No VM needs to exist, and no connection is made:

```sh
scuro policy routes web.json db.json
```

Each file is checked as the VM it names. To check a file under the name that the VM will have,
write `VM=FILE`. The file is renamed and checked as `scuro create` does, so a name that the
policy cannot have, such as `host` or the name of a VM it routes to, is refused. So is `=FILE`
with no name, as an unset shell variable gives:

```
$ scuro policy routes web-2=web.json db.json
FROM   TO  PORT  STATUS   NOTE
web-2  db  5432  Blocked  db allows web, not web-2

Error: 1 of 1 route is blocked
    In db.json, add "web-2" to the "from" list of port 5432 in network.listen
```

| Status | Meaning |
| --- | --- |
| Agreed | both files allow the route |
| Blocked | one file is missing its part. The last lines name the file and the change |
| Unknown | the other end is not among the files checked |
| Remote | the route leads to or from another host. That host's policy is not checked |

Scuro shows the smallest change that corrects the route, and the file for it. A `listen` rule then
allows only this one caller. Scuro does not change the file itself. Check the files again after you
edit them. The exit status is 1 when a route is blocked, so a script can run the check. With
`-json`, the output has `policies`, `routes` (each with `from`, `to`, `port`, `status`, `note`,
`fix`, `fix_file` and `local_ports`) and the counts `agreed`, `blocked`, `unknown` and `remote`.

For VMs that exist, the Network screen of the dashboard and `scuro report` compare both sides
of each route in the same way. The dashboard shows the same check for policy files on the page of
each policy.

### Check project access

Two policies can agree on a connection that your application should never allow.
A [project](projects.md) lists the routes its VMs may use, and `scuro project check`
reports any route the policies open that the project does not list. In a directory of
policies you trust, run `scuro project init` once to list the current routes. Run
`scuro help guide projects` to read the guide in your terminal.

## Does it fit on the host?

`scuro start` refuses a VM whose memory (`memory_mib` plus about 256 MiB for QEMU) is more
than the host has available, or whose scratch disk is more than the disk holding the VM's
state has free, and says which and by how much. `scuro import` does the same for the disk
copies it makes, before it converts anything. The check refuses only a need that clearly
exceeds what is free right now. It does not reserve memory or disk space. If Scuro cannot read the
free memory or disk space, the VM starts without this check. To switch it off for every VM, run the root helper
with `-no-fit-check`.

### Limits for all VMs

A host can have a limit for the total number of vCPUs and the total amount of memory of its VMs. The limits apply
to the running and paused VMs of all users, so `scuro limits set` and `scuro limits clear` ask for `sudo`:

```sh
scuro limits set -vcpus 12 -memory-mib 16384
scuro limits show
scuro limits clear
```

No limits are set by default. `set` changes only the limits that are named in the command, and the value 0 removes
a limit. Scuro adds up the values `vcpus` and `memory_mib` in the policies of the VMs, not their current use. It
refuses to start or restart a VM that would exceed a limit. `scuro start -dry-run` reports this without starting
the VM.

A new limit takes effect immediately, but never stops a VM. If the running VMs already exceed the new limit, no
other VM can start until enough of them are stopped.

The memory limit counts only the memory that the VMs can use. QEMU needs about 256 MiB more for each VM. For
example, eight VMs with 2 GiB each fit a limit of 16 GiB, but can use up to 18 GiB of the host. Set the limit low
enough to leave memory for QEMU and for the host itself.

The limits are in `/etc/scuro/limits.json`. Only root may own or change that file. When it is damaged or
another user can change it, no VM starts until `scuro limits set` with both values or
`scuro limits clear` replaces it.

## Fields

`image.min_tier` sets the required image trust level. Both a native workload and the
supplied Debian bootstrap image meet the `native` tier. Debian's workload description
sets `root: vault` so the installed system stays writable. See [guest profiles](architecture.md#guest-profiles).

`scuro import-oci` builds a signed `native` image from a container archive. The `oci`
tier describes digest-pinned OCI manifests.

| Field | Rules |
| --- | --- |
| `version` | Must be `1`. |
| `name` | 1-63 chars, `a-z0-9-`, starts with a letter. This is the VM's identity for routes. |
| `image.name` | Optional. The installed image a new VM made from this policy boots. Leave out to boot the image named like the policy. `scuro gpu setup` and `scuro policy new -image IMAGE` write it, and a new VM's own policy names the image it boots. A VM keeps the image it was made with: a policy applied later does not change it, and a different `image.name` does not prevent the change of a running VM. |
| `image.min_tier` | `native` (signed manifest + dm-verity), `oci` (digest-pinned) or `fullvm` (hash-pinned). |
| `image.digests` | Exact `sha256:<hex>` pins. For native images, use the hash of the signed manifest bytes. For imported disks, use the hash of the initial raw template. Required unless `min_tier` is `native`. |
| `image.rollback_protection` | Optional. Leave out for the default (on). `required`: refuse to start if the host has it off, or if the image has no release number. `off_insecure`: this VM may start older builds of its image. See [rollback protection](images.md#rollback-protection). |
| `image.disk_verify` | Optional, for imported disk images. Leave out for the default (on): the disk is checked against its signed hash when the VM's own copy is made. `off_insecure`: skip that check for this VM (the signature and size are still checked). See [importing](import.md). |
| `resources.vcpus` | 1-64. |
| `resources.memory_mib` | 32 MiB to 1 TiB. A VM with a GPU requires at least 512 MiB. |
| `resources.scratch_mib` | Optional scratch disk size. |
| `resources.scratch_encryption` | Optional. Leave out for the default (on): the guest encrypts its scratch disk with a per-run key that never leaves guest memory. `required`: encrypted even if the host has it off. `off_insecure`: this VM's scratch disk is plain text on the host disk. See [storage](storage.md#scratch-disk). |
| `resources.vault_mib` | Optional size of a persistent disk (the vault), mounted at `/vault`, that outlives the VM. 16 or more. See [vaults](storage.md#vaults). |
| `resources.vault_seal` | Optional, with `vault_mib`. Leave out for the default: encrypted, the key sealed in the VM's virtual TPM to what it booted, so a changed kernel command line, agent or workload cannot unlock it. The VM then needs a vTPM, or it does not start. `off_insecure`: no encryption, no TPM needed. See [vaults](storage.md#vaults). |
| `resources.max_pids` | Reserved. Scuro rejects nonzero values. Guest process limits are unavailable. Host cgroups cap QEMU threads separately. |
| `boot.tpm` | Optional. Leave out for the default: a virtual TPM with measured boot when the host has swtpm and the VM has a secure channel, otherwise none (the host says so). `required`: refuse to start without it. `off_insecure`: no TPM. See [boot trust](boot-trust.md). |
| `boot.kernel` | Optional. Leave out to boot the kernel the image was built with. `cpu` or `gpu`: the host's selected signed kernel of that kind (`scuro kernel ls`), so one image runs on either. |
| `boot.disk` | Optional, for imported disk images. Leave out to keep the VM's disk between runs. `ephemeral`: a fresh copy every run, deleted when the VM stops. See [importing](import.md). |
| `volumes` | Optional. Signed read-only data volumes, as `{ "name": ..., "mount": ... }`. `mount` is `/models` or `/data`, each used once. |
| `gpu.mode` | `none` or `vfio`. |
| `gpu.card` | `auto` or a card's PCI address (`0000:01:00.0`). Scuro assigns the card and its functions in the same IOMMU group. It rejects a group with a non-bridge device from another PCI slot. `auto` selects the only [supported GPU](gpu.md#supported-gpus) with an IOMMU group, or the only one bound to VFIO when there are several. Scuro refuses a card that is not supported. Use `card` or `devices`. |
| `gpu.devices` | PCI addresses (`0000:01:00.0`), passed exactly as listed. List every non-bridge function in each IOMMU group you intend to assign. |
| `gpu.vram_wipe` | Optional. Leave out for the default (zero GPU memory when the VM ends). `required`: wipe even if the host turned it off. `off_insecure`: skip the wipe for this VM. See [GPUs](gpu.md#memory-wipe). |
| `gpu.driver` | Optional. A signed GPU driver volume (built by `scuro gpu setup`), mounted read-only at `/driver`. The guest loads the driver from it. `auto`: the newest installed driver volume built for the selected GPU kernel that covers the policy's cards, preferring one made for those exact cards. Needs `boot.kernel` `gpu`. See [GPU in the Debian machine](gpu.md#how-the-driver-volume-works). |
| `network.egress[]` | `host` **or** `cidr`, plus `ports`. `protocol` may be omitted or `tcp`. Required `access`: `full` (opaque) or `read_only` (GET/HEAD/OPTIONS only, router inspects. A `cidr` rule cannot use it). `host: "*"` is any public name. With `full` it gives [full Internet](#full-internet). A rule without `access` is refused. See [read-only egress](#read-only-egress). Optional `internal: true` (cidr rules only): opens a range inside the private networks (see [host access](host-access.md#reaching-the-local-network)). |
| `network.bandwidth` | Optional speed cap for traffic to outside hosts: `{up_mbit, down_mbit}`, 1-100000 each, at least one. Bursts of one second pass at full speed. See [speed and data limits](#speed-and-data-limits). |
| `network.byte_budget` | Optional data cap for traffic to outside hosts: `{upload_mib, download_mib, period, per_destination}`. `period` is `run` (default), `hour` or `day`. See [speed and data limits](#speed-and-data-limits). |
| `network.inspect_requests_per_minute` | Optional, 0-6000. Request cap per host for `read_only` rules. Default 600. |
| `network.secrets[]` | Optional credential swap: `{name, env, hosts[], header, format?}` or, on the receiving side, `{name, env, verify: true}`. Optional `type: "general"` or `"api_key"` requires that exact secret type. Without it, either of the two is accepted. The VM gets a placeholder in `env`. The policy router puts the real value (from `scuro secret set NAME`) into `header` of requests to `hosts`. A host written `NAME.scuro` is another VM (it needs a route): its calls are encrypted end to end, so this VM's own agent does the swap. `verify: true` is for the VM that checks the credential: it gets the real value in `env` (no hosts, header or format). Login uses `type: "login"`, `header: "Authorization"` and `format: "Basic {secret}"` for HTTPS destinations only. It cannot use `verify`, VM routes or `host.scuro`. Fixed at start. See [secrets](secrets.md). |
| `network.host_services[]` | Optional. `{port, address?}`: the VM may reach one TCP port on this machine as `host.scuro:PORT`. The host firewall must list the port too (`scuro firewall allow-host-port PORT`). See [host access](host-access.md#reaching-a-service-on-the-host). |
| `network.local_ports[]` | Optional. `{local, to, port}`: a port on the VM's `127.0.0.1` that leads to `host` or to another VM's port, for programs that ignore proxy settings. Fixed at start. See [host access](host-access.md#reaching-a-service-on-the-host). |
| `network.routes[]` | `{to, port}`: may connect to that workload's port. |
| `network.listen[]` | `{port, from[]}`: accepts connections from those workloads. Both VMs must allow a VM-to-VM connection. An entry `PEER/NAME` names a workload on a paired host (see [peers](peers.md)). |
| `network.host_exec` | `true`: the host may run commands and copy files in this VM through its guest agent (`scuro exec`, `scuro cp`), as the workload's unprivileged user, or as root in a machine whose root is its vault (the [Debian machine](debian.md)). Off when omitted. Can be changed on a running VM with `scuro policy apply`. Disabling it ends open sessions (see [running VMs](running-vms.md#run-commands-and-copy-files)). |
| `network.remote[]` | `{peer, vm, port}`: may connect to that port of a workload on a paired host, as `VM.PEER.scuro`. The `listen` rule on the other host must also allow it (see [peers](peers.md)). |
| `network.connect_rate` | `{per_second, burst}`. Default 20/s, burst 40. |
| `network.secure_channel` | Optional. Leave out for the default (on). `required`: refuse to start if the host has it off. `off_insecure`: this VM does not use it. See [channels](channels.md). |
| `network.end_to_end` | Optional. Leave out for the default (on): VM-to-VM streams are encrypted agent to agent, so the policy router cannot read them. `required`: the same as the default. `off_insecure`: this VM does not use it. Both VMs of a route need the same setting. See [channels](channels.md#end-to-end-encryption-between-vms). |

## Change a running VM's network rules

Edit the policy file, then preview the change. `-dry-run` prints what would change and applies
nothing:

```sh
scuro policy apply -dry-run VM FILE
```

When the preview shows the change you want, apply it and answer the question:

```sh
scuro policy apply VM FILE
```

VM chooses the VM: its label, its hostname or `@HOSTNAME`. FILE can be written for any hostname:
the VM gets a copy with its own hostname, and the file stays as it is. Nothing links the
VM to the file afterwards, so a later edit of the file changes no VM until you apply it again. A
file whose routes or listen entries name the chosen VM would make that VM connect to itself, so it
is refused and nothing changes. Instead of a file, give the name of a policy in the policy
directories. The command first lists the changes (`+` added, `-` removed), then replaces the
`network` section. If the change gives the VM more access, or if Scuro is not sure, the command asks
before it applies the changes. A script
has no terminal to answer on, so it adds `-y`, which skips the question only: the command still
previews and prints the changes. Scuro applies only the changes that the preview showed. Nothing
changes if the VM restarted or stopped after the preview, if another VM now has the hostname, or if
the VM got another policy. Run the command again to see the new changes.

A program that shows the review itself runs two commands. The first reports `base`, which names the
state of the VM and the exact policy it compared. The second applies only that:

```sh
scuro policy apply -dry-run -json @HOSTNAME FILE
scuro policy apply -y -base BASE -json @HOSTNAME FILE
```

If the VM, its policy or FILE changed after the first command, the second one refuses and nothing
changes. Use `-y` only after a person approved the changes that the first command listed.

To read the policy of a VM, use `scuro policy show @HOSTNAME`. It shows the active policy of a
running VM and the saved policy of a stopped VM. With `-json` it gives the whole policy document.

The daemon closes open connections that the new policy denies. New
connections follow the new rules. Both policies must allow a route between VMs, so to add one, you
usually apply both policies.

Only `network` can change this way. Inside `network`, `secure_channel`, `end_to_end`, `secrets` and
`local_ports` are fixed when the VM starts. `host_exec` can change while the VM runs. On a machine whose root is
its vault, such as the [Debian machine](debian.md), turning `host_exec` on lets the host run commands
as root in the VM. If anything else differs (image, resources, boot, GPU, volumes), apply refuses
and names the field.

To change a setting fixed at startup, [apply the policy while the VM is stopped](#change-a-stopped-vms-settings).
Restarting the VM alone keeps the saved policy.

If Scuro warns that it could not save the rules, the running VM uses the new rules and the next start
uses the old rules. The command then exits with status 1 and prints the command to run again, with the
VM as `@HOSTNAME`. Fix the save problem and run it before you restart the VM: the preview then says
that the VM already uses these rules and that its saved policy differs. The command then only saves the
rules.

Scuro gives the same warning when the saved definition with that hostname belongs to another user. It
keeps that definition as it is and never shows it to the owner of the running VM. Its owner or root can
remove it after the VM stops.

Saving can change what the VM may do after its next restart even when the running VM does not
change. The preview lists those changes under **At the next start**. Unless Scuro verifies that
they only remove access, it asks before saving, even when the live part of the change only removes
access (`-y` answers for a script). If the saved policy changed after the preview, Scuro changes nothing.

## Add one site

`scuro policy apply -allow-read HOST:PORT VM` adds one [read-only](#read-only-egress) rule without a policy
file. HOST is one full name, without `*`. It works like any other apply: it shows the change, asks, and takes
`-dry-run`, `-y`, `-base` and `-json`.

```sh
scuro policy apply -allow-read files.example.org:443 VM
```

Scuro adds the rule to the current policy and to the saved policy for the next start. When these two are different,
all other differences stay. When only one of them has the rule, only the other one changes. For a stopped VM,
Scuro changes the saved policy.

Scuro refuses the rule, and changes nothing, in these cases:

- A policy already gives full access to the site. A read-only rule would change nothing.
- A stored secret of the VM is for this site. The rule would also send the secret there. Change the policy file.
- Inspection is off on the host, or a network block is active for the VM (`scuro control status` shows it).

Scuro does not look up the name, so check it for mistakes. Read-only access still lets the VM send data in
web addresses and headers. `git clone` over HTTPS and most APIs need full access.

A program that shows the review adds `-instance ID` to both commands. Scuro then refuses the change when the VM
stopped or restarted.

## Change a stopped VM's settings

For a VM that is stopped, `scuro policy apply` replaces its saved policy as a whole, and it asks
first, because the next start uses the new policy (`-y` answers for a script). Use it to save
new resources, volumes, GPU or boot settings for the next start. `-dry-run` lists every change,
such as `resources.memory_mib 8192, was 4096`, with the network changes, and runs the same vault
checks as the apply.

Stop the VM and preview the edited file. If the VM is already stopped, skip the first command.

```sh
scuro stop VM &&
scuro policy apply -dry-run VM FILE
```

Check the preview. If the changes are correct, apply the file and start the VM.

```sh
scuro policy apply VM FILE &&
scuro start VM
```

If the new settings change a boot measurement for a sealed vault, Scuro refuses to start and
keeps the data encrypted. Run `scuro vault upgrade NAME` to review the change and upgrade the vault,
then run `scuro start NAME`. Make a backup of the stopped vault before you approve the change.
See [vault upgrades and recovery](storage.md#upgrade-a-vault-for-a-new-image-or-settings).

## What a policy can never grant

- UDP, and so QUIC and HTTP/3. Clients fall back to TCP.
- Ports 53 and 853. The policy router answers DNS requests. Direct DNS over TLS would bypass this check.
- Hosts that are IP literals (use `cidr`), single-label names, `*.tld` wildcards, and local
  suffixes (`localhost`, `local`, `internal`, `home.arpa`, `lan`, `intranet`).
- Addresses in loopback, private, CGNAT, link-local (including the 169.254.169.254 metadata
  service), multicast, reserved and documentation ranges, and IPv6 prefixes that contain an IPv4 address.
  The policy router also checks every resolved address, so a public name pointing at a private
  address is refused at connect time. The only way to open a private range is described in
  [host access](host-access.md#reaching-the-local-network).

## Read-only egress

A full egress rule (`"access": "full"`) lets the VM open a TCP connection
to a host and port. The policy router passes the data through and cannot read it. With a **read-only**
rule, the VM can read from a host, or from any public host, but cannot upload files there.

```json
"egress": [
  { "host": "api.example.com", "ports": [443], "access": "full" },
  { "host": "*", "ports": [80, 443], "access": "read_only" }
]
```

- `host: "*"` means any public name. IP addresses never match it, and the usual refusals still
  apply. With `full` instead of `read_only` it gives [full Internet](#full-internet).
- A name that matches both kinds of rule uses the `full` rule.
- Only host rules can be `read_only`, not `cidr` rules.

For a destination behind a read-only rule the policy router ends TLS itself, makes its own
connection to the real server (checking the server's certificate and name against the host's
trusted roots, with no way to turn that off), and forwards only requests that pass these
checks:

- The method is `GET`, `HEAD` or `OPTIONS`.
- No request body: no `Content-Length` above 0, no `Transfer-Encoding`, `Expect` or `Trailer`.
- No `Upgrade` (so no WebSocket), no `CONNECT`, no absolute-form request target, HTTP/1.x only.
- The `Host` header and the TLS server name equal the host the connection was allowed to,
  which stops domain fronting.
- URL at most 4 KiB, request head at most 32 KiB.
- A request rate per host of `network.inspect_requests_per_minute` (default 600, up to 6000).
  This is an average rate. After a pause, a VM can send up to a sixth of it (at least 10 requests)
  at once. The router counts the requests for 4096 hosts for each VM. If the VM used all of these
  hosts in the last seconds, the router refuses a new host until one of the counts is free again.

The policy router rewrites every request it forwards, so what it checked is exactly what the server
gets. Plain HTTP (port 80) gets the same checks without TLS. Every forwarded or refused
request is logged.

A connection counts as opened only when TLS works on both sides. When the certificate of the
site cannot be verified, `scuro info` shows "TLS failed between Scuro and the site". When the
program in the VM does not accept the certificate of Scuro, it shows "TLS failed between the VM
and Scuro".

**What it does not stop.** A read-only rule stops uploads and POST-style leaks. It does not
stop small leaks through the URL, query string, headers or cookies of a GET. The limits for size
and rate make such a leak smaller, and the log shows the requests. But they cannot prevent it. Use named hosts instead of
`*` if the workload does not need to browse.

**The cost.** For read-only hosts the policy router sees the plain text of requests and responses.
A `full` rule also requires inspection if the destination uses credential swap.
Read-only rules do not change VM-to-VM routes or the secure channel. If you do not trust the host, do not use read-only rules. Programs that pin
certificates or bring their own CA list (some Java, Go and Rust programs) fail on inspected
hosts, and the policy router blocks the requests. A `full` rule avoids inspection only if the host does not require credential swap.

**How the guest trusts the policy router.** Each VM gets its own certificate authority when it
starts. Its key exists only in router memory and is discarded when the VM stops. The guest agent
fetches the certificate over the secure channel before the workload starts, builds a bundle
in `/run/scuro-ca` (the image stays read-only) and sets `SSL_CERT_FILE`, `CURL_CA_BUNDLE`,
`REQUESTS_CA_BUNDLE`, `GIT_SSL_CAINFO`, `CARGO_HTTP_CAINFO` and `NODE_EXTRA_CA_CERTS`. The
authority signs only for the host the guest was allowed to reach, and only that VM trusts it.
The image needs the `ca-certificates` package, which Scuro's images have.

With `scuro daemon -no-inspect`, the router supplies no inspection CA. It refuses
read-only connections and connections that require credential swap, even if the
egress rule permits full access. Other full-access connections still work.
The INSPECT column in `scuro ps -v` shows `read-only`, `swap` or both when the router
reads a VM's traffic. It shows `off` when rules exist but inspection is off.

From inside a VM with such a rule, a quick check:

```
curl -sS -o /dev/null -w '%{http_code}\n' https://example.com/                 # 200
curl -sS -o /dev/null -w '%{http_code}\n' -X POST -d x=1 https://example.com/   # 403
```

## Speed and data limits

Both are optional and off by default. The policy router enforces them on the guest's side of every
stream to an outside host, so the guest cannot get around them. Traffic between VMs is not
counted. Both can change on a running VM with `scuro policy apply`.

```json
"network": {
  "bandwidth":   { "up_mbit": 10, "down_mbit": 100 },
  "byte_budget": { "upload_mib": 500, "download_mib": 4096, "period": "day", "per_destination": true }
}
```

**Speed.** `up_mbit` limits what the VM sends out and `down_mbit` what comes back, in
megabits per second (1 to 100000). A direction left out is unlimited. All the VM's streams
share the limit. Up to one second at the limit passes at full speed, then traffic is paced.

**Data.** `upload_mib` and `download_mib` cap the bytes in each direction, counted on the
link to the guest, so TLS overhead counts. When a budget is used up, Scuro closes the open streams
and refuses new connections until the next period starts.

| `period` | The counter starts over |
|---|---|
| `run` (default) | When the VM starts |
| `hour`, `day` | At the next UTC hour or day |

By default one budget covers the whole VM. With `"per_destination": true` each egress rule
has its own. A wildcard rule such as `*.example.com` is one destination, so all names under
it share one budget. All sites of a `*` rule count as one destination. Counters live in router memory: after a
[daemon restart](running-vms.md#if-the-daemon-restarts) the earlier usage is unknown, so
limited outside traffic stays blocked for the rest of the current hour or day (or until the VM
is restarted, for a `run` budget). The dashboard then shows the usage as unknown.

## DNS: what is checked

The policy router looks up names itself and checks every address in the answer. A name that
resolves to a private, loopback, link-local, metadata or this host's own address is refused,
whatever the rule says. The answers themselves are not authenticated. If an attacker on the
path spoofs a public address, the workload's own TLS check against the real name fails for
a full rule, and the policy router makes the same check for an inspected rule. Plain HTTP has no
such check, so use HTTPS or a resolver you trust.
