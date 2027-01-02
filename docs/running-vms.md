# Running VMs

Use the CLI to manage VM state, inspect logs, run commands, copy files, and connect to services. To create a VM, see [Getting started](getting-started.md).

## Start, stop and manage

Scuro saves a VM's label, hostname, policy, image, and owner so you can start it again
by name after it stops. Each start makes new channel keys and a new scratch disk
when the policy requests one. A vault or a persistent imported disk keeps its data
across starts.

| Command | What it does |
|---|---|
| `scuro create [-from POLICY] [-hostname HOSTNAME] [-project PROJECT] LABEL` | Save a new VM with the label LABEL, without starting it. It copies the `debian` policy unless you give `-from`. See [Create a VM from a policy](#create-a-vm-from-a-policy) |
| `scuro create -start ... LABEL` | Save a new VM and start it |
| `scuro create -connect ... LABEL` | Save a new VM, start it, wait for SSH and log in, in this terminal. A failed login leaves the VM running |
| `scuro create -start -forget-on-stop ... LABEL` | Start a new VM and remove its saved definition when it stops. Its vault or imported disk stays |
| `scuro create -start -reuse-vault -hostname HOSTNAME ... LABEL` | Start a new VM with the vault of a removed VM that had the same hostname. `-reuse-disk` does the same for an imported disk |
| `scuro try POLICY -- COMMAND` | Run one command in a new VM, then remove the VM and its vault. See [Try a command in a new VM](#try-a-command-in-a-new-vm) |
| `scuro stop VM` | Request shutdown. Scuro can force power-off if shutdown fails |
| `scuro stop -force VM` | Turn it off at once |
| `scuro start VM` | Start a saved, stopped VM again |
| `scuro restart VM` | Stop the VM, then start it again |
| `scuro pause VM`, `scuro resume VM` | Pause the VM's CPUs, and resume them |
| `scuro clone [-image I] [-hostname HOSTNAME] [-project PROJECT] [-start] VM LABEL` | Save a copy of the VM's policy and image with the label LABEL and a new hostname, with new, empty storage |
| `scuro rename [-definition ID] VM LABEL` | Change the label of a VM. Its hostname stays |
| `scuro rm [-y] [-dry-run] [-instance ID] [-definition ID] VM` | Remove a stopped VM's saved definition. It shows what goes and what stays, then asks; `-y` answers for a script, and `-dry-run` shows the same and removes nothing |
| `scuro ps -a` | List saved VMs too, including stopped ones |

`scuro create -from NAME` looks for `NAME.json` in `$SCURO_POLICY_PATH`,
`~/.config/scuro/policies`, and `/etc/scuro/policies`, and boots the image
called NAME. Use `-image IMAGE` to choose a different image. A saved VM never
decides the image of a new one. Every VM `create` makes is new: it never
replaces a saved definition. To start a saved VM again, run `scuro start VM`.

### Remove a stopped VM

Both `scuro rm` and `-forget-on-stop` keep persistent storage. Before it asks, `scuro rm` shows a review: the label and
hostname, the state and image, the projects the VM leaves, the vault or imported disk that stays with its size, and
**Rules That Stay**: the rules in the policies of other VMs that still name it (outgoing routes to it and listen
entries that let it call). Removing the VM leaves those rules in place; remove them in the dashboard's Network ›
Routes or with `scuro project disconnect`. Unreadable lists appear as **Unknown**.
A warning names each project file that Scuro could not read.

Save the policy with `scuro policy save @HOSTNAME FILE` before removing the definition.
To reopen a sealed vault you also need its original image build. After confirmation,
Scuro checks the review again and refuses removal if it changed.

For scripts, `scuro rm -dry-run -json VM` changes nothing. It reports `state`, `image`,
`definition`, `instance` (the current or last boot), `projects`, `vault`
(`mib`), `disk` (`bytes`), `rules_that_stay`, `unknown`, the lists that could not be read (`network` when the rules
of the other VMs could not be read), and `issues`, why a project could not be read. `verdict` is `eligible` (the
removal would go ahead), `refused` or `unknown` (the VM list could not be read), with the `reason`. The exit status
is 0 only for `eligible`. With `-instance ID` or `-definition ID` the review also checks that the saved VM is that
boot or that definition, and names what it checked in `checked_instance` and `checked_definition`. To remove only
what was reviewed, run `scuro rm -y -definition ID VM` with the reviewed `definition`.

| Action | Saved definition | Persistent data (vault or imported disk) |
|---|---|---|
| `scuro stop NAME` | Kept for `scuro start` | Kept. The scratch disk is deleted |
| Stop of a VM started with `-forget-on-stop` | Removed | Kept |
| `scuro rm NAME` | Removed | Kept, and listed |
| `scuro clone NAME NEW` | New definition with the same policy and image | New, empty storage for NEW. Nothing is copied |
| End of `scuro try POLICY -- COMMAND` | Removed | Deleted, unless `-keep` was given or a `-out` copy failed |
| `scuro vault rm NAME`, `scuro disk rm NAME` | Not changed | Deleted permanently |

Use `scuro ps -a` and `scuro storage ls` to see what remains. Delete them with `scuro vault rm NAME` or `scuro disk rm NAME`. To attach a retained vault to a new VM with the same hostname, run `scuro create -start -reuse-vault -hostname HOSTNAME -from FILE LABEL`, with `-image IMAGE` when the image has another name than the policy. The vault must exist: Scuro does not create an empty vault instead. `scuro vault show NAME` shows the image in the **Image** row. In New VM, type that hostname in **Hostname** and set **Reuse Vault** to **Yes**. Use the original boot settings. See [Vaults](storage.md#vaults) and [Imported disks](import.md).

### Stop, pause and resume

**Clean stop.** `scuro stop` asks the VM's agent to stop. The workload gets SIGTERM (SIGKILL
10 seconds later), the VM wipes GPU memory and powers itself off. If it has not powered off
after 30 seconds (`-t SECONDS`, up to 180), Scuro forces it off. Scuro also forces it off immediately
with `-force`, or if the guest agent does not answer, for example in an old image or while the VM still
starts. Forced power-off can lose unsaved work. If Scuro cannot confirm that GPU memory was
wiped, it marks the GPU for a wipe before the next VM can use it. For a clean shutdown
only, use `scuro stop -instance ID @HOSTNAME` without `-force`. If that request times
out, check `scuro ps -a` before trying again.

**Pause.** `scuro pause` stops the CPUs. Memory, GPU, scratch disk and keys stay inside the
running QEMU process and nothing is written to disk, so a paused VM has the same
protections as a running one. It cannot answer requests or `scuro attest` until resumed. In a script, add `-instance ID`
to `scuro pause` or `scuro resume`: if the VM restarted or was replaced, Scuro refuses and nothing changes.

### Clone or rename a VM

A clone copies the *definition* (policy and image name). It does not copy memory or
disks. The copy also accepts the public SSH keys for login that the VM got when it
was created. `scuro clone -dry-run VM LABEL` shows the copy, its access, the number of these keys and whether it can start, and
saves nothing. A clone of a GPU VM uses the same GPU, so only one can run at a time.
Use `scuro clone -project PROJECT VM LABEL` to add the copy to a [project](projects.md).
Omit `-project` to leave it out of projects. `scuro rename` changes only the label: the VM
keeps its hostname, address, policy, storage and projects, even while it runs and with a vault
or imported disk. In a script, add `-definition ID` with the `definition` from
`scuro ps -a -json`. Scuro then refuses the change if the VM was removed and created again
under the same hostname. `scuro start` takes `-definition ID` even for a VM that never ran. `scuro rm` removes a VM from its projects.

To save exactly the copy that a preview showed, take three values from `scuro clone -dry-run -json web "Web copy"`:

| In the preview | Option of the clone |
| --- | --- |
| `source_definition` | `-definition` |
| `name` | `-hostname` |
| `base` | `-base` |

```sh
scuro clone -definition SOURCE_DEFINITION -hostname web-copy -base BASE web "Web copy"
```

`-base` needs the other two. Use the same label, and the same `-image` if you gave one. The clone is refused when the
VM, its policy, its keys or the settings of the copy changed since the preview. The free resources of the host and the
installed build of the image are not part of this check. They can change before the copy starts.

### Saved policies and saved VMs

`scuro start VM` uses the VM's saved policy, not the file. To start with a
changed file, run `scuro policy apply VM FILE` while the VM is stopped (then any field may
change), then `scuro start VM`. `policy apply` on a running VM also updates the
saved policy.

**Why no memory snapshots.** Saving a VM's memory would write its encryption keys, channel keys
and everything the workload holds to the host disk, and resuming a copy would run two VMs with
the same identity. Stop and start, or pause and resume, instead.

Saved VMs are kept in `/var/lib/scuro-daemon/HOSTNAME.json`, owned by the `scuro` user and private.
The daemon checks every file as strictly as a new start and skips any that fail.

### Labels and hostnames

A VM has a label and a hostname. The label is the name people read, such as `Web Server`. It
can have spaces, capitals and punctuation, up to 128 characters. The hostname is the technical
name: `web-server`. Policies, routes, projects, storage, SSH and the address `web-server.scuro`
use the hostname, and it never changes for the life of the VM.

```bash
scuro create "Production Web Server"
scuro start "Production Web Server"
scuro rename production-web-server "Customer Portal"
scuro info "Customer Portal"
```

After the rename, `scuro info` shows the same hostname and address:

```text
  Label      Customer Portal
  Hostname   production-web-server
  Address    production-web-server.scuro
```

- `scuro create LABEL` makes the hostname from the label: lower case letters and digits joined
  by hyphens. `John's Sandbox` becomes `johns-sandbox`, and `GPU Worker #2` becomes
  `gpu-worker-2`. A hostname starts with a letter, so `3D Renderer` becomes `vm-3d-renderer`,
  and `Host` becomes `vm-host`. When the hostname is taken by a saved VM, a running VM, or a
  retained vault or disk, Scuro adds `-2`, `-3` and so on. The result shows the hostname.
- `-hostname HOSTNAME` chooses the hostname exactly. It fails when the hostname is taken, and is
  never changed. Use it in a script that must know the hostname.
- A command that takes a VM accepts its hostname or its exact label. When the text names more
  than one VM, the command changes nothing and lists the hostnames. Write `@HOSTNAME`, such as
  `scuro stop @database-2`, to name a VM by its hostname only. `-y` skips only the question, and not this check.
  When the list of VMs
  cannot be read, only `@HOSTNAME` works, and nothing is changed. Scripts should use `@HOSTNAME`
  or JSON output, where `name` is the hostname and `label` the label. The project commands
  (`project add`, `remove`, `connect`, `disconnect`) take a VM the same way.
- Other users do not see your labels. `scuro ps` shows a LABEL column when a VM has a label
  that differs from its hostname.

### Create a VM from a policy

`scuro create` saves a new VM from a policy, so a second VM needs no edited copy of a policy
file. POLICY is a name from the policy directories, or the path of a policy file. Without
`-from`, it is `debian`. The VM boots the image the policy names in `image.name`, or the
installed image named like the policy. A policy file without `image.name` needs `-image IMAGE`.
Use `-image` to choose another image. Scuro copies the policy
and sets its name to the hostname. Before it saves anything, it checks the start: the image, the
kernel, the hostname and the host capacity. First preview the new VM:

```bash
scuro create -dry-run work
```

Check the policy and the start plan in the preview. When they are right, create the VM and
start it:

```bash
scuro create work
scuro start work
```

- The hostname must be free. No saved VM, running VM, retained vault or imported disk can use
  it. A hostname made from the label skips the taken ones.
- `-image IMAGE` overrides the policy's `image.name`. If neither is set, Scuro uses the
  policy name. A saved VM does not select the image.
- A VM that takes a login from SSH keys, such as a Debian machine, gets the keys in `~/.ssh`
  when it is created.
- `-dry-run` shows the policy of the new VM and its start plan, and saves nothing.
- `-project PROJECT` adds the new VM to a [project](projects.md) once it is saved.
- A secret that the policy uses and that is not set gives a warning. The VM cannot start
  until it is set.
- Without `-start`, a shortage of host capacity is a warning and the VM is saved. With `-start`,
  a shortage stops the command and nothing is saved.
- `scuro clone` copies a saved VM. `scuro create` starts from a policy.
- The saved VM holds its own copy of the policy, and no file is written. `scuro policy save VM
  FILE` writes it to a file, for example to keep with a vault backup. See
  [Back up a vault](storage.md#back-up-a-vault).

### Preview a start

```bash
scuro start -dry-run VM
scuro create -dry-run -start -from POLICY.json -image IMAGE LABEL
```

The preview shows current host memory, QEMU overhead, scratch allocation, and any
new vault space or growth. Disk checks group allocations on the same filesystem
and measure a retained vault on the filesystem that holds its disk. The plan
also shows the boot kernel and selected GPU driver volume where applicable.
For imported images it shows the logical template size. A sparse copy can use
less space. Add `-json` to use the result in a script.

The preview reserves nothing. Scuro checks capacity again at start, then
allocates the storage and prepares the VM.

### What a start confirms

A start is a success when QEMU has set up the VM and runs it. If QEMU cannot do that, the command
fails with the reason, and `scuro logs VM` has the full text. If the VM stops a moment after its
start, the command says so. A short workload does this too.

A success does not mean that the programs in the VM are ready. To wait until a VM takes commands,
use `scuro exec -check -wait 60 VM`. `scuro ssh -check VM` asks the SSH server once. `scuro ps`
shows the health.

## Who may do what

On a host with more than one user, each VM belongs to the user who started it. Only the owner
and root can stop, restart, pause, resume, start, clone, rename or remove it, read its logs or
console, forward to it, `ssh` or `cp` to it, or apply a policy to it. Everyone allowed to use
Scuro can still start VMs and run `scuro ps`, which shows an OWNER column. A refused request
says who owns the VM.

The owner is the user the kernel reports for the connection to the daemon, not anything the
client says, and is kept with the saved VM across daemon restarts. An image signed with
`scuro image sign` belongs to whoever signed it: only that user or root can delete or re-sign
it. A refused signature leaves the image without a new owner. If the daemon stops in the
middle of a signing, the image can keep an owner although it was not signed. Root can then
stop the `scuro` service, delete `/var/lib/scuro-daemon/image-owners/NAME` and start the service.
Ownership protects VMs from other host users. It does not change what a VM can reach.
`scuro daemon -insecure-no-vm-owners` lets every allowed user manage every VM (for a
single-user host only. The daemon warns at start).

### Remove a user's access

`sudo scuro user rm NAME` denies that user new connections to Scuro. It does not stop the
user's VMs and does not remove their vaults, disks, images or policy files. Before maintenance,
run `scuro report` as root to see what each user still has, then stop or remove what must go.

## See how it is doing

```sh
scuro ps               # a table: name, state, health, uptime, CPU, memory, disk, image, security
scuro ps -v            # adds CID, PID, owner, GPU and each security check
scuro logs NAME        # what the VM printed (-n LINES for the last lines, -f to go on with new text)
scuro info NAME        # what its policy allows, and why the router recently refused it something
scuro net activity NAME  # the sites it reached, and the ones that were refused
scuro attest NAME      # what it booted, checked against its image
scuro report           # an inventory of everything you have; -summary, -json
scuro dashboard        # all of this live, with keys instead of commands
```

The host keeps the end of what a VM prints: once a console log takes 16 MiB on the disk, only its
last 4 MiB stay. `scuro logs -f` ends when the VM stops, and a restart does not continue it. With
`-instance ID`, `scuro logs` reads only the log of that start, and fails if the VM has started again. When the
host removes text before `-f` has printed it, a warning marks the place. The log of a VM stays after the VM stops,
also with `-forget-on-stop`, until a VM with the same hostname starts.

`scuro ps` prints one line for each VM: name, state, health, uptime, CPU, memory, scratch and
vault use, image and a security summary. `scuro ps -v` adds a second line under each running VM
with every security check (channel, scratch, TPM, E2E, then net and inspect). In a narrow window
it drops the least important columns instead of wrapping. Piped, it prints one line per VM
starting with the name, followed by `key=value` fields (new fields are only ever appended, so
scripts keep working).

| Column | Meaning |
|---|---|
| HEALTH | `ok`: the guest agent answered. `starting`: no answer yet and the VM is under 90 seconds old. `no-reply`: older than that and silent. `-`: unknown (stopped or paused) |
| CPU | Share of CPU the guest spent busy since `ps` last asked |
| MEMORY | Guest memory in use out of the total. It excludes reclaimable cache. |
| SCRATCH, VAULT | How full the scratch disk and the vault are; `-` when the VM has none |
| SECURITY | `No alerts`, `Pending`, the name of one alert, or a count such as `2 alerts`. Run `scuro ps -v` for details. |

Color (off when piped or with `NO_COLOR`): green is correct, yellow needs attention (for
example plain scratch), red is wrong (a plaintext link, no reply, an open network). CPU, memory
and disk turn yellow from 70% and red from 90%.

**Network check.** A few seconds after it starts, each guest checks that the policy router is its
only way to the network. It looks for a network interface with an address and tries a direct
connection to a public address. If either works, `scuro ps` shows `Net Open` in red. A normal
VM has no network device, so `scuro ps -v` shows `Net Isolated` in green.

To type at an imported VM's serial console (the login prompt): `scuro console NAME`. Leave with
Ctrl-] then q, or press Enter and type `~~.` (two tildes and a period), also over SSH.

### Check which sites a VM uses

`scuro net activity NAME` shows the connections of a running VM to sites outside. Each row has a
destination, a result, a count and the time of the last one, newest first.

The list has names, addresses and ports. It never has web addresses, headers, content or secrets.
The daemon keeps it only in memory, so it is empty again after a start of the VM or of the
daemon. The first line shows the time of its first entry. Only the owner of the VM and root can read it. Connections to other
VMs, to paired hosts and to `host.scuro` are not in it.

Scuro keeps 64 rows for opened connections and 64 for all other results. When a list is full, a
new row replaces the one that was not used for the longest time, and the output shows how many
rows were removed.

`Opened` means that a connection was made. It does not mean that a download or a login worked.
`Request refused` counts HTTP requests on an open connection, so one connection can have both.

In a script, use `-json`, and `-instance ID` to read one boot only. Each event adds 1 to `seq`. A row with a
`last_seq` above an earlier `seq` is new since then, as long as `epoch` is the same.

| `kind` | `code` | Result | Meaning |
|---|---|---|---|
| `opened` | `opened` | Opened | The connection works. With read-only access or a stored secret, TLS works on both sides too |
| `refused` | `address_not_allowed` | Address not allowed | The program used an IP address, and no `cidr` rule has it |
| `refused` | `budget_unknown` | Byte budget unknown | The service restarted during a budget period |
| `refused` | `budget_used` | Byte budget used up | See `network.byte_budget` |
| `refused` | `inspection_off` | Inspection is off | The service runs with `-no-inspect` |
| `refused` | `malformed` | Malformed request | Only in `vm_events` |
| `refused` | `name_not_allowed` | Name not allowed | The text is not a valid name. Scuro does not keep it |
| `refused` | `networking_blocked` | Network block is active | See `scuro control status` |
| `refused` | `no_rule` | No rule for this destination | The policy does not have this name |
| `refused` | `port_blocked` | Port always blocked | Port 53 (DNS) or 853 (DNS over TLS). No rule can open them |
| `refused` | `port_not_in_rule` | Port not in the rule | A rule has this name with other ports |
| `refused` | `rate_limited` | Too many new connections | Only in `vm_events`. See `network.connect_rate` |
| `refused` | `resolves_to_blocked_address` | Name resolves to a blocked address | A public name with a private address |
| `refused` | `too_many_streams` | Too many open streams | Only in `vm_events` |
| `failed` | `connect_failed` | Could not connect | The site did not answer |
| `failed` | `guest_tls_failed` | TLS failed between the VM and Scuro | The program does not accept the certificate of Scuro, or brings its own list of certificates. See [read-only egress](policy.md#read-only-egress) |
| `failed` | `name_not_found` | Name not found | DNS has no address for this name |
| `failed` | `site_tls_failed` | TLS failed between Scuro and the site | The certificate of the site is not valid, or the site does not speak TLS 1.2 or later |
| `request_refused` | `credential_refused` | Credential not sent | A stored secret needs TLS and its own header |
| `request_refused` | `method_not_allowed` | Method not allowed | Such as POST on a read-only site. `git clone` over HTTPS needs it |
| `request_refused` | `policy_changed` | Policy changed | The rule was removed while the connection was open |
| `request_refused` | `request_limit` | Too many requests | See `network.inspect_requests_per_minute` |
| `request_refused` | `request_not_allowed` | Request not allowed | Such as a GET with a body, or a `Host` header for another site |

To allow a refused site, add read-only access for it. The program can then use GET, HEAD and OPTIONS:

```sh
scuro policy apply -allow-read files.example.org:443 NAME
```

`git clone` over HTTPS and most APIs need full access. See [Add one site](policy.md#add-one-site).

### VM status for other programs

`scuro watch -json NAME` sends the status of a running VM to another program until the VM stops.
It prints one JSON object in each line. Only the owner of the VM and root can use it. To look at a VM
yourself, use [Live View](dashboard.md#live-view) in `scuro dashboard`.

| `record` | Meaning |
|---|---|
| `snapshot` | The first record, with all parts |
| `update` | Only the parts that changed. Each part is complete and replaces the earlier one |
| `heartbeat` | Nothing changed for five seconds |
| `end` | The VM stopped (`end.reason` is `stopped`) or started again (`replaced`, and `end.instance` is the new start) |

Each record has `name`, `instance` (the ID of this start of the VM), `seq` (1 more with each record) and `at`. When the
VM stops or restarts, the stream ends. To watch the next start, run the command again. With `-instance ID`, the command
fails if the VM has another ID now, because it started again. With `-stdin-cancel`, the command ends when its standard
input closes, so it also ends when your program ends. `scuro logs -f` has the same option.

| Part | Content |
|---|---|
| `vm` | `label`, `state`, `health`, `exec_state` and `started`. In addition to the states of `scuro ps`, `state` can be `stopping`, and `unavailable` with a `reason` when Scuro cannot read it. A later version can have more states |
| `resources` | `allocated` is what the policy gives to the VM. `used` is what the guest measured at `sampled_at`, about once in a second: `cpu_percent` is the share of all vCPUs together, from 0 to 100, and the other values are MiB. `used` is null when there is no measurement, and `reason` says why: `waiting`, `starting`, `no_reply`, `paused`, `stopping` or `no_agent` |
| `network` | The fields of [`scuro net activity -json`](#check-which-sites-a-vm-uses). `destinations` counts all rows, also the rows that Scuro has removed since. `repeats` counts the repeated attempts. `refused` has the last twenty refusals, also those for other VMs, paired hosts and host services |
| `budget` | `limited` is false when the policy has no `network.byte_budget`. `state` is `ok`, `near`, `spent` or `unknown`. `counters` has `used_bytes` and `limit_bytes` for each `scope` and `direction`. `used_bytes` is null when Scuro does not know the use, for example after a restart of the service. That is not zero |
| `controls` | `network_blocks` (`host`, `user`, `vm`), `actions` that are possible now, and the hashes of the current policy and of the policy for the next start |

Scuro sends at most four records in a second. A program that reads slowly gets fewer records. If it stops reading for a
short time, it then first gets a few older records, and `at` shows their time. If it reads nothing for a long time, Scuro
ends the stream.

The exit status is 0 after an `end` record. When the connection to the service is lost, there is no `end` record,
the exit status is 1, and the VM may still run.

### Check the host inventory

`scuro report` lists guest kernels, machines, routes, host access, full internet access,
forwards, images, policies, secrets (names and types only), vaults,
disks and graphics cards. It changes nothing. The VISIBILITY column shows if a list has only the
items of the user (Own) or those of the whole host (Host): the machine list shows every user's VMs, and DETAIL
counts the user's own. Routes are Host when the user can see the rules of every VM, as root does,
or when the host has no VMs, and Own otherwise. Host Access is then Mixed: the host firewall is the same for every user, and
the VM requests next to it are those of the VMs whose rules the user can see. If Scuro cannot read a part, a warning names it, and its count shows `?`
(`"complete": false` in JSON). Routes to VMs on other
hosts are counted as remote, apart from blocked routes.

## Run commands and copy files

With `network.host_exec` on in the policy, `scuro exec` runs a command in a VM and `scuro cp`
copies files in and out through the guest agent. The VM needs no sshd, no key and no network
card, and this grants no guest network access: the host starts the session.

```json
"network": { "host_exec": true }
```

```sh
scuro exec workbench -- python3 -c 'print(sum(map(int, open("/scratch/data.csv"))))'
scuro exec -dir /scratch -t 60 workbench -- sh -c 'ls | wc -l'
scuro cp data.csv workbench:/scratch/
scuro cp -r workbench:/scratch/out ./results
```

To work in the VM, open a shell in it. The VM needs no SSH server:

```sh
scuro exec -tty workbench
```

It is off unless the policy says so. `scuro policy apply` can turn it on or off for a running
VM, and turning it off ends open sessions.

- A command runs as the workload's unprivileged user with the workload's restrictions: no new
  privileges and no capabilities. It can still change data that user can write,
  including a mounted vault. In a [Debian machine](debian.md), commands run as
  root with the ordinary machine privileges instead. Granting `host_exec` there
  gives the host full control of the guest system. It remains off unless the policy enables it.
- The working directory and environment are the workload's, plus the proxy and CA settings and
  any `-env KEY=VALUE`. At most eight commands run in a VM at once.
- `-t SECONDS` ends the command (status 124). If `scuro exec` is interrupted or the connection
  drops, the guest agent kills the command and everything it started.
- `-no-stdin` sends EOF immediately. Use it for background commands and for commands that read piped input to EOF even when you pass their input as arguments. For example, use it when running Pi with a prompt argument from a terminal.
- `scuro exec -max-bytes N NAME -- COMMAND` stops the session if guest stdout exceeds N bytes.
  Scuro counts bytes before terminal filtering or JSON capture. A stream can receive the first
  N bytes. If the output is larger, the command fails with an error, also with `-json`. The limit does not count stderr.
- `scuro exec -check NAME` checks the guest's command context through the same authorized connection as exec, without running a command. A guest agent older than the host cannot answer the check: the error says so, and `-wait` stops at once instead of waiting. Rebuild the image to update its guest agent. A VM that stopped and a VM that another boot replaced each get their own error.
- If the connection closes before the exit status arrives, `scuro exec` fails and says that the command may have finished. If it closes before the guest agent confirms the start, `scuro exec` says that the command may have started. Check its effects before running it again. Scuro never runs a command again by itself.
- On a terminal, the output passes the same filter as `scuro console`: text, colors and cursor movement stay, and
  sequences that could write the clipboard, change the title or make the terminal type a reply are removed. A file, a
  pipe and `scuro exec -json` get every byte unchanged. Treat the output as untrusted, even after decoding the JSON.
- `scuro exec -tty VM [COMMAND]` gives the command a terminal, so editors, pagers and password prompts work. Without
  a command, it opens `bash`, or `sh` if the VM has no `bash`. The program follows the size of the window, Ctrl-C
  goes to the program, and errors are part of the output. Scuro must run in a terminal itself. `-json`, `-no-stdin`
  and `-max-bytes` are not available with `-tty`. The terminal has no mouse support.
- If a program with a terminal does not answer, press Enter and type `~~.` (two tildes and a period). This ends the
  session and stops the programs that were started in it, also those in the background. The end of the
  connection and a closed window do the same. A program that made a session of its own continues, such as `tmux`.
  The keys also work while the VM takes no input. If 1 MiB of input waits and the VM takes nothing for 5 seconds,
  Scuro ends the session and drops the rest of the input.
- The image needs a guest agent of v0.1.0-alpha.5 or later for a terminal. `scuro exec -check -tty NAME` checks this
  without running a command. Otherwise, rebuild the image.
- `-instance ID` uses one boot of the VM only. `scuro ps -json` shows the ID.
- The policy router relays input and output without logging them. It logs the program name, without
  arguments, with `audit=true`. A session ends after ten minutes without input or output, and a session
  with a terminal ends after 24 hours.
- A VM needs a workload that keeps running, since it stops when the workload exits.
  The `workbench` image has one for general use.

### VM terminal in other programs

`scuro terminal -json NAME` opens a terminal in a VM for a program that shows it, such as Scuro Desktop.
It opens the same shell as `scuro exec -tty NAME`, or runs a command after NAME. With `-ssh`, it logs in as
`scuro ssh NAME` does. For your own work, use those two commands.

Scuro interprets the control sequences of the guest itself, and sends the other program only characters, colors and the
position of the cursor. The guest therefore cannot write to the clipboard, change a window title or type into the
terminal. The text still comes from the guest, so the program must not trust it.

Scuro prints one JSON object in each line. `record` is `screen`, or `end` at the end.

| Field of `screen` | Meaning |
|---|---|
| `cols`, `rows` | The size. `-cols` and `-rows` set the size at the start (default 80 by 24). The largest size is 500 by 200 |
| `lines` | The lines that changed. The first record, and the first record after a change of the size, have all lines. Each line has its `row`, its `runs`, and `wraps` when its text continues in the next line |
| `runs` | Parts of a line with one style: `text`, its width in `cols`, `fg` and `bg`, and `bold`, `dim`, `italic`, `underline`, `inverse` and `strike`. A wide character has a separate run |
| `fg`, `bg` | A color: a number of the terminal palette from 0 to 255, or `#rrggbb`. Without this field, use the default color of your program |
| `cursor` | `row`, `col` and `visible`, which is false when the cursor is below the view |
| `history`, `back` | `history` is the number of earlier lines that Scuro keeps, at most 5000. `back` is the number of lines between the view and the newest lines |
| `full_screen` | True if the program uses the whole screen, such as an editor. Such a program has no history |

`end` has the `exit` status of the program, or a `message` when Scuro does not know it. The exit status of
`scuro terminal` is then 0. When the terminal cannot open, there is no record, and the exit status is 1.

Your program writes one JSON object in each line to the standard input:

| Input | Meaning |
|---|---|
| `{"text":"ls"}` | Text that the user types. Control characters are removed |
| `{"key":"Enter"}` | A key, with the names of key events in a browser. `ctrl`, `alt` and `shift` are true or false |
| `{"paste":"one\ntwo"}` | Text from the clipboard. Ask the user first if it has more than one line, because a shell can run each one at once |
| `{"scroll":3}` | Show earlier lines. A negative number shows later lines. A full-screen program gets arrow keys instead |
| `{"size":{"cols":120,"rows":40}}` | A new size |

The terminal and its programs end when the standard input closes. One line of input has at most 1 MiB. Scuro sends at most
thirty `screen` records in a second. A program that reads slowly gets fewer records, and the next record has all changes.

Use `scuro cp -transport agent` to require the guest agent and the
`network.host_exec` permission. Use `-transport ssh` to require SSH and
an allowed guest SSH port. The default `-transport auto` tries the
guest agent first. Scuro can select SSH if the guest agent transport is unavailable.
Use `USER@NAME:PATH` to select a guest account. An explicit account,
port, or key selects SSH. A copy that starts on one transport continues
on that transport. Pass `-v` to show the transport.

For programs, `-instance ID` copies only to or from that boot of the VM, `-json`
reports the result as one object, and `-stdin-cancel` cancels the copy when
standard input closes. With `-json` or `-stdin-cancel`, a copy over SSH asks no
questions, so the key must be unlocked, for example with `ssh-add`.

For agent copies, files travel as a tar stream. Treat files from a VM as
untrusted. Scuro extracts only regular files and directories inside the
destination, and only under the name that was requested, so a VM cannot
replace another file in that directory. It rejects links, devices, absolute
paths, and paths with `..`. It removes set-id bits. If the destination directory
already holds a link, a pipe or a device under a name that arrives, the copy
stops instead of writing through it. Name the link itself as the destination
to write to the file behind it. A file that is larger than the free space is
refused before it is written. With `-max-mib N`, a copy from a VM stops before its files are
larger than N MiB together. Files that were already copied stay. This limit works only through the guest agent. Scuro also bounds the incoming archive, allowing extra space for tar headers and padding.

A guest agent copy replaces an existing file without a question. The new file
takes its place when it is complete, with the same owner and permissions. If
the copy stops before that, the existing file stays and the part that arrived
is removed. A copy over SSH writes into the existing file, so a copy that stops leaves a part.

Ctrl-C cancels a guest agent copy. Files that were already copied stay.

Use `-r` to copy directories. A destination ending with a slash,
or an existing directory, receives the files inside it. Otherwise, the path names one file.

For scripts and agents, `scuro exec -json` waits for the command and prints `schema_version`,
`name`, `exit_code`, `timed_out`, `stdout`, `stderr` and `truncated` (each stream is kept up to
4 MiB). Its own exit status is 0 when the command ran and 1 when Scuro could not run it.
Imported VMs have no workload to run commands as.

## Try a command in a new VM

`scuro try` runs one job in a VM that exists only for that job. It makes a new VM from a policy,
waits until the VM takes commands, copies files in, runs the command, copies files out, and
removes the VM and its vault.

```bash
scuro try -in data.csv -out result.txt workbench -- sh -c 'sort data.csv | uniq -c > result.txt'
scuro try debian
```

| Step | What happens |
|---|---|
| Start | The VM gets a new name, `POLICY-try-XXXXXX`. It starts like `scuro create -start -forget-on-stop`: a new VM that never uses an existing VM or retained storage |
| Commands | Through the guest agent if the policy has `network.host_exec`. Otherwise over SSH, which needs a `listen` rule for port 22 from the host and the OpenSSH client on the host |
| Disk | An imported disk image gets a fresh copy of its disk for the trial (`boot.disk` `ephemeral`), deleted when the VM stops. The policy file is not changed |
| `-in FILE` | Copied into the home directory of the command, before the command. Repeat `-in` for more files. Directories are copied with their contents |
| Command | Runs in the home directory. Without a command, `try` opens an SSH session, and the next steps start when the session ends |
| `-out PATH` | Copied out of the VM after the command, into `-to DIR` (default: the current directory). A relative PATH is in the home directory |
| End | The VM stops, its definition goes, and its vault and any imported disk copy are deleted |

- Before it starts the VM, `try` makes sure that no file in DIR has the name of an `-out` copy.
  Each copy arrives in a new directory in DIR first and is then moved into place in one step that
  fails if the name exists by then, so a copy never replaces a file, even when two trials use
  the same DIR. If the VM sends files with other names, Scuro refuses the copy. A copy that cannot be moved into
  place stays in its directory in DIR, and the summary names that directory.
- Every `-out` path is tried, even after the command failed: a log can explain the failure.
- If a `-out` copy fails, the VM stays running, so the files in it can be copied by hand. The
  summary lists each path that was not copied. `-keep` keeps the VM in every case. Stop it with
  `scuro stop NAME`, and delete its vault with `scuro vault rm NAME`.
- The summary shows only what Scuro confirmed. `VM` is `Removed`, `Stopped` (its definition
  stays), `Running` or `Unknown`. `Vault` is `Removed`, `Kept` or `Unknown`. `Disk`, for an
  imported image or one Scuro cannot find in the image list, comes from a lookup of that one
  disk: `Removed` when its directory is gone, `Kept` when it is there (the VM still runs, or its
  deletion failed), or `Unknown` when the lookup fails or the disk's record cannot be read. An
  `Unknown` disk is never counted as removed. If the disk is not a temporary copy, it belongs to
  another VM with the same name, so it is `Unknown` too. A hint shows the commands that remove
  what stays. Each has the instance or vault ID of this trial (`scuro stop -instance ID NAME`,
  `scuro rm -instance ID NAME`, `scuro vault rm -id ID NAME`), so it does nothing
  if another VM or vault has the name now. Without these IDs, the hint shows only commands that
  change nothing. A hint never has a command that deletes a disk, because a disk has only its name.
  Use `scuro disk ls` to see a disk that stays.
- Over SSH, the status of `ssh` cannot tell a command's own exit status from a lost connection,
  because both can be 255. The command leaves an exit record in the home directory, and `try`
  reads it with a second connection. Without the record the result is unconfirmed: the command
  may not have started, may have run, or may still run. Unless the time limit expired, `try` exits with 1 and shows
  `Status Unknown`. Do not run a command again only because its result is unconfirmed.
- Over SSH, `-t SECONDS` ends the connection, but the command in the VM can continue. `try` still
  reads the record. It has the exit status of the command, which can also be 124. Without a
  record, the result is unconfirmed: `timed_out` and `unconfirmed` are true, `ran` is false, `exit_code` is null, and
  `try` exits with 124 (1 with `-json`).
- Press Ctrl-C during startup to cancel the trial. Scuro tries to remove the temporary VM
  and its storage. It can force the VM off if shutdown fails. With `-keep`, Scuro leaves
  the VM running. If a command was already sent over SSH, it may continue in the VM.
  Check the VM and storage summary before retrying.
- If the command fails, `try` returns its exit status, or 124 on timeout, even if a copy
  or cleanup also fails. `Status` describes the command. Check the error message and
  the `Not Copied`, `VM`, `Vault` and `Disk` rows for other failures.
  If the command succeeds, a failed Scuro step gives exit status 1. Ctrl-C gives 130.
- `-wait SECONDS` limits the wait for the VM to take commands. The default is 15 minutes,
  because a Debian machine installs its system at its first start. A trial with `debian` takes
  several minutes and needs access to the Debian package sources.
- `-json` prints one object with `action`, `name`, `instance`, `policy_file`, `image`, `ran`,
  `exit_code` (null when the command did not run or its result is unconfirmed), `timed_out`, `interrupted`, `stdout`,
  `stderr`, `truncated`, `outputs` (each with `path` and `file`), `missing_outputs` (each with
  `path`, `file`, `error`, and `staged` when the copy stays in a directory), `unconfirmed` (true
  when the end of an SSH command could not be confirmed; `ran` is false and `exit_code` null),
  `vm`, `vault`, `disk` (`none` for a Scuro image), `removed` (true only when the VM, its vault
  and any imported disk copy are confirmed gone), and `error` when a step
  failed. The exit status is 0 when the Scuro steps worked, whatever the status of the command,
  and 1 when they did not.
- A command through the guest agent gets no terminal, and its session ends after ten minutes
  without input or output.

## ssh and forwarded ports

```sh
scuro ssh debian
scuro ssh debian uname -a
scuro ssh -user USER -i ~/.ssh/KEY box uname -a     # another login and key
scuro ssh -check debian        # does sshd answer? (no NAME: check every running VM)
scuro forward -d model-server 8080      # reach a port in the VM, in the background
scuro forward check model-server 8080  # check the guest TCP port once
scuro forward ls
scuro forward stop model-server 8080
```

`forward check` opens and closes one TCP connection from the guest agent to the service on
guest loopback. It requires the same host listen permission as a forward. An older guest agent
can leave the result unconfirmed. TCP success confirms the socket is reachable. Use a request
to the application to check its response.

A service that does not answer can fail at three different points. Check them in order:

| Question | Check | Success means |
|---|---|---|
| May the host reach the port? | `network.listen` in `scuro policy show @HOSTNAME`, or the VM's Reach section in the dashboard | The policy has `{"port": PORT, "from": ["host"]}` |
| Does a program listen on the port? | `scuro forward check NAME PORT` | The guest accepted a TCP connection |
| Does the application answer? | A request through `scuro forward -stdio NAME PORT` | The response has the expected status and content |

`scuro ssh NAME` waits up to 15 minutes for the VM's SSH server. While it waits, press
Ctrl-C to cancel the connection attempt. The VM keeps running. Run `scuro ssh NAME`
again to reconnect. After login, type `exit` to return to the host shell.

`scuro ssh NAME COMMAND` works like `ssh`: the shell in the VM interprets COMMAND, so local
quoting and `--` do not keep the boundaries between arguments. For separate arguments, such as
data that holds spaces, use `scuro exec NAME -- printf '%s' 'a b'` when the policy has
`host_exec`. Do not put untrusted data into a shell command. An SSH session, like command
output, can send terminal control sequences, and Scuro does not clean them.

- Run `scuro ssh -check NAME` to check once for an SSH response without logging in. While the
  VM starts, the command says that SSH is not ready and exits with 1.
- Run `scuro ssh -no-wait NAME` to skip the readiness check and try to connect immediately.
  The connection can fail if the SSH server is still starting.
- Run `scuro ssh -instance ID NAME` to connect only to the boot with that instance ID
  (`scuro ps -json` shows it). When the VM restarted or was replaced, the connection stops
  with an error and reaches nothing else. `scuro create -connect` and the dashboard's
  **Open Terminal** use this.

The connection goes over vsock through the daemon, so the VM needs no network. The policy
must let the host reach sshd (`"listen": [{"port": 22, "from": ["host"]}]`). The port is
taken from the policy (22, then 2222, then the only one), or use `-port N`. A forward is
protected with a per-run key (read the key file again after a restart). `-raw` disables the key.

**Browsers.** An HTTP forward needs the key as a Bearer token in each request, and a browser cannot
send one. To open a forwarded web page in a browser, use `scuro forward -raw NAME PORT`. That forwards
plain TCP with no key, so any program on this machine can reach the port while the forward runs. Use it
on a machine with one user, and stop it when done.

**No long command lines.** Run `scuro ssh -setup` once, and plain `ssh`, `scp`, `sftp` and
`rsync` work with `NAME.scuro`:

```
ssh debian.scuro
rsync -a ./src/ debian.scuro:src/
```

`-setup` adds (or updates) one marked block for `Host *.scuro` at the top of `~/.ssh/config`
and does not change the rest. `-i KEY` sets the key and `-user USER` the login user for every VM. If
only one VM needs another user, add a `Host NAME.scuro` entry for it. In a
[Debian machine](debian.md), the login user has your user name, and `scuro ssh` uses it automatically. `scuro ssh -config` prints the block
instead of writing it. Run `-setup` again after moving or reinstalling scuro.
`scuro ssh -setup -remove` removes the block again (`scuro uninstall` does this too).

**Host keys.** If a VM keeps its SSH host key between boots, as an imported disk does, `scuro ssh` saves the key at the
first connection in `~/.config/scuro/known_hosts`. If the key is different later, SSH refuses the connection. After an intentional change,
run `scuro ssh -forget NAME`. The disk or the vault of the VM has the key, so `scuro rm NAME` keeps
the saved key while one of them exists. Scuro deletes it together with the last storage of the VM. A native guest creates a new key at every boot and uses SSH without this check.
Use `-no-pin` to turn the check off.

`scuro cp` over ssh runs `scp` on the same connection, so it needs the OpenSSH client here and
`sshd` with sftp in the VM. A VM path is `NAME:PATH` or `USER@NAME:PATH`. Exactly one side is a
VM (copy through this machine to move data between two VMs).

## Block the network or pause all VMs

If you suspect that a program in one of your VMs is doing something harmful, one command blocks the network of all
your VMs or pauses them. The VMs are not stopped, so they can still be examined, and nothing in their memory is lost.
[Network block for one VM](#network-block-for-one-vm) describes the same block for a single VM.
In the terminal dashboard, press `!` to open **Host › Controls**. From the CLI, use `scuro control`:

```sh
scuro control status
scuro control network block        # and: scuro control network restore
scuro control vms pause            # and: scuro control vms resume
sudo scuro control vms pause -all  # the VMs of all users (root only)
```

| Command | Effect | Ended by |
|---|---|---|
| `network block` | Scuro closes all open connections of the VMs and refuses new ones. The VMs keep running | `network restore` |
| `vms pause` | Scuro blocks the network in the same way and also pauses the virtual CPUs. Each VM keeps its memory, scratch disk, vault and GPU | `vms resume` |

Each command asks for confirmation, which `-y` skips in a script. The commands apply only to your own VMs. With
`-all`, root can block or pause the VMs of all users, and only root can end this block or pause.

**Network block.** The block stops all connections of the VMs to the Internet, to services on the host and to other VMs.
It also stops all access from the host to the VMs: port forwards, `scuro ssh`, `scuro exec` and `scuro cp`. The VMs
can still be inspected and stopped. The block does not affect data that a VM has already sent.

**Pause.** While the pause is active, your VMs cannot be started, resumed or restarted, but `scuro stop -force NAME`
can still power them off. A paused VM keeps using its memory, and the GPU can finish work that it has already received.
`vms resume` resumes only the VMs that this pause stopped. A VM that was already paused with `scuro pause` stays
paused. The network works again as soon as the VMs run again, unless it was also blocked with `network block`. In
that case, `network restore` is still necessary.

Both settings remain active after a restart of the daemon, because Scuro saves them in
`/var/lib/scuro-daemon/control/state.json`. If this file is damaged, Scuro cannot determine which VMs were blocked. It
then blocks the network of all VMs and does not start any VM until the file is repaired or restored from a backup. Do
not delete the file, because this would end every block and pause.

### Network block for one VM

To examine a VM while it has no network, block the network of this VM only:

```sh
scuro control network block NAME
scuro ssh NAME                       # still works, also scuro exec and scuro cp
scuro control network restore NAME
```

In the terminal dashboard, select the VM and press `N`.

| Traffic | During the block |
|---|---|
| Internet, host services, other VMs and paired hosts, in both directions | Refused. Pending and open connections close |
| `scuro forward`, and plain `ssh NAME.scuro`, editors and other programs that use it | Refused, because a tunnel can carry any traffic |
| `scuro ssh`, `scuro exec` and `scuro cp` | They work as the policy allows |
| Inspect, pause and stop the VM | They work |

- The block lasts until the network is restored or the VM stops. It stays active after a restart of the
  daemon. A new start of the VM, also by `scuro restart`, is not blocked.
- A program in the VM cannot end the block. If the guest reboots during the block, the VM stops and does not start
  again.
- The block does not end a plain `scuro ssh` login on the SSH port 22 or 2222. It ends the session if the SSH
  configuration of the user adds a tunnel, forwards keys or a display, or allows the command line `~C`, because such a session
  can carry other traffic. OpenSSH before 9.2 always allows `~C`. A new `scuro ssh` during the block turns these
  functions off and prints a message about it.
- A login, a command or a copy can still move data between the VM and this host. The block does not limit programs on
  this host that send this data to another place.
- `scuro ps` shows `Network Blocked`. `scuro control status` shows each VM that is blocked alone.
- When root blocks the network of a VM, only root can restore it. If all VMs of the user or the whole host are also blocked, the
  VM stays blocked until that block ends too.

## If the daemon restarts

With the default setup, restarting **only the daemon** (`scuro.service`) reconnects the policy router
to the VMs still running under the root helper. VM memory, scratch, vault mounts and processes stay
in place. Open network streams drop, so applications must reconnect. A paused VM stays paused
and a network block stays active.

Before accepting traffic, the new daemon takes over its listeners, applies the saved network block and VM pause again,
asks the root helper for the live VMs and checks each one's owner, policy and keys. The saved VM
files do not change the owner or the policy of a running VM, and the current rules do not replace
the saved policy for the next start. These are lost: open sessions, the network activity,
the list of recent refusals and the rate counters. Byte counters are not saved, so limited
outside traffic stays blocked for the rest of the hour or day (until a restart for a `run`
budget). See [Speed and data limits](policy.md#speed-and-data-limits).

If the record of a VM is missing or not valid, the VM continues to run, but its network stays blocked.
`scuro ps -a` shows the reason. These checks leave VM state and keys unchanged. A restart of
the **helper** or the whole host is different: QEMU stops with the root helper, and VMs must start
again. Keep the CLI, daemon and helper at the same version.
