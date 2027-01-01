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
| `scuro create -start -reuse-vault -hostname HOSTNAME ... LABEL` | Start a new VM that attaches the vault a removed VM of that hostname left behind. `-reuse-disk` does the same for an imported disk |
| `scuro try POLICY -- COMMAND` | Run one command in a new VM, then remove the VM and its vault. See [Try a command in a new VM](#try-a-command-in-a-new-vm) |
| `scuro stop VM` | Request shutdown. Scuro can force power-off if shutdown fails |
| `scuro stop -force VM` | Turn it off at once |
| `scuro start VM` | Start a saved, stopped VM again |
| `scuro restart VM` | Stop, then start: a fresh boot |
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
| `scuro stop NAME` | Kept for `scuro start` | Kept. Scratch ends |
| Stop of a VM started with `-forget-on-stop` | Removed | Kept |
| `scuro rm NAME` | Removed | Kept, and listed |
| `scuro clone NAME NEW` | New definition with the same policy and image | New, empty storage for NEW. Nothing is copied |
| End of `scuro try POLICY -- COMMAND` | Removed | Deleted, unless `-keep` was given or a `-out` copy failed |
| `scuro vault rm NAME`, `scuro disk rm NAME` | Not changed | Deleted permanently |

Use `scuro ps -a` and `scuro storage ls` to see what remains. Delete them with `scuro vault rm NAME` or `scuro disk rm NAME`. To attach a retained vault to a new VM with the same hostname, run `scuro create -start -reuse-vault -hostname HOSTNAME -from FILE LABEL`, with `-image IMAGE` when the image has another name than the policy. The vault must be there: Scuro never makes an empty one in its place. `scuro vault show NAME` shows the image in the **Image** row. In New VM, type that hostname in **Hostname** and set **Reuse Vault** to **Yes**. Use the original boot settings. See [Vaults](storage.md#vaults) and [Imported disks](import.md).

### Stop, pause and resume

**Clean stop.** `scuro stop` asks the VM's agent to stop. The workload gets SIGTERM (SIGKILL
10 seconds later), the VM wipes GPU memory and powers itself off. If it has not powered off
after 30 seconds (`-t SECONDS`, up to 180) it is turned off. A VM is also turned off at once if
you pass `-force`, if the guest agent cannot be asked (an image from before clean stop, a VM still
starting), or on timeout. Forced power-off can lose unsaved work. If Scuro cannot confirm that GPU memory was
wiped, it marks the GPU for a wipe before the next VM can use it. For a clean shutdown
only, use `scuro stop -instance ID @HOSTNAME` without `-force`. If that request times
out, check `scuro ps -a` before trying again.

**Pause.** `scuro pause` stops the CPUs. Memory, GPU, scratch disk and keys stay inside the
running QEMU process and nothing is written to disk, so a paused VM exposes nothing a running
one does not. It cannot answer requests or `scuro attest` until resumed. In a script, add `-instance ID`
to `scuro pause` or `scuro resume`: if the VM restarted or was replaced, Scuro refuses and nothing changes.

### Clone or rename a VM

A clone copies the *definition* (policy and image name), never memory or
disks, and boots fresh. The copy also accepts the public SSH keys for login that the VM got when it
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
  `scuro stop @database-2`, to name a VM by its hostname only. The VM is looked up after the
  command's options and after `--` alike, and `-y` skips only the question. When the list of VMs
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
last 4 MiB stay. `scuro logs -f` ends when the VM stops, and a restart does not continue it. When the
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

Color (off when piped or with `NO_COLOR`): green is as intended, yellow needs a look (for
example plain scratch), red is wrong (a plaintext link, no reply, an open network). CPU, memory
and disk turn yellow from 70% and red from 90%.

**Network check.** A few seconds after it starts, each guest checks that nothing leads out
except the policy router: it looks for a network interface with an address and tries a direct
connection to a public address. If either works, `scuro ps` shows `Net Open` in red. A normal
VM has no network device, so `scuro ps -v` shows `Net Isolated` in green.

To type at an imported VM's serial console (the login prompt): `scuro console NAME`. Leave with
Ctrl-] then q, or press Enter and type `~~.` (two tildes and a period), also over SSH.

### See which sites a VM uses

`scuro net activity NAME` shows the connections of a running VM to sites outside. Each row has a
destination, a result, a count and the time of the last one, newest first.

The list has names, addresses and ports. It never has web addresses, headers, content or secrets.
It is only in the memory of the service. It starts again when the VM or the service starts, and
the first line shows since when. Only the owner of the VM and root can read it. Connections to other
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
| `refused` | `networking_blocked` | Networking blocked by host controls | See `scuro control status` |
| `refused` | `no_rule` | No rule for this destination | The policy does not have this name |
| `refused` | `port_blocked` | Port always blocked | Port 53 (DNS) or 853 (DNS over TLS). No rule can open them |
| `refused` | `port_not_in_rule` | Port not in the rule | A rule has this name with other ports |
| `refused` | `rate_limited` | Too many new connections | Only in `vm_events`. See `network.connect_rate` |
| `refused` | `resolves_to_blocked_address` | Name leads to a blocked address | A public name with a private address |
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

### Check the host inventory

`scuro report` lists guest kernels, machines, routes, host access, full internet access,
forwards, images, policies, secrets (names and types only), vaults,
disks and graphics cards. It changes nothing. The VISIBILITY column says whether a list is the
user's own (Own) or the whole host's (Host): the machine list shows every user's VMs, and DETAIL
counts the user's own. Routes are Host when the account sees the rules of every VM, as root does,
or when the host has no VMs, and Own otherwise. Host Access is then Mixed: the host firewall is the same for every user, and
the VM requests next to it are those of the VMs whose rules the account sees. A part it cannot read is named in a warning, and its count shows `?`
(`"complete": false` in JSON), so an unread list never looks empty. Routes to VMs on other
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
  grants administration of the guest system. It remains off unless the policy enables it.
- The working directory and environment are the workload's, plus the proxy and CA settings and
  any `-env KEY=VALUE`. At most eight commands run in a VM at once.
- `-t SECONDS` ends the command (status 124). If `scuro exec` is interrupted or the connection
  drops, the guest agent kills the command and everything it started.
- `-no-stdin` sends EOF immediately. Use it for background commands and for commands that read piped input to EOF even when you pass their input as arguments. For example, use it when running Pi with a prompt argument from a terminal.
- `scuro exec -max-bytes N NAME -- COMMAND` stops the session if guest stdout exceeds N bytes.
  Scuro counts bytes before terminal filtering or JSON capture. A stream can receive the first
  N bytes. Exceeding the limit returns an error, including with `-json`. Stderr is independent.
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
replace another file in that folder. It rejects links, devices, absolute
paths, and paths with `..`. It removes set-id bits. If the destination folder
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
or an existing folder, receives the files inside it. Otherwise, the path names one file.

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
  Each copy arrives in a new folder in DIR first and is then moved into place in one step that
  fails if the name exists by then, so a copy never replaces a file, even when two trials use
  the same DIR. A copy that brings back other names is refused. A copy that cannot be moved into
  place stays in its folder in DIR, and the summary names that folder.
- Every `-out` path is tried, even after the command failed: a log can explain the failure.
- If a `-out` copy fails, the VM stays running, so the files in it can be copied by hand. The
  summary lists each path that was not copied. `-keep` keeps the VM in every case. Stop it with
  `scuro stop NAME`, and delete its vault with `scuro vault rm NAME`.
- The summary shows only what Scuro confirmed. `VM` is `Removed`, `Stopped` (its definition
  stays), `Running` or `Unknown`. `Vault` is `Removed`, `Kept` or `Unknown`. `Disk`, for an
  imported image or one Scuro cannot find in the image list, comes from a lookup of that one
  disk: `Removed` when its folder is gone, `Kept` when it is there (the VM still runs, or its
  deletion failed), or `Unknown` when the lookup fails or the disk's record cannot be read. An
  `Unknown` disk is never counted as removed. A kept disk that is not a fresh-every-run copy
  belongs to another VM that took the name, so it is `Unknown` too. A hint names the commands that
  remove what stays. Each names the trial's own instance or vault ID (`scuro stop -instance ID NAME`,
  `scuro rm -instance ID NAME`, `scuro vault rm -id ID NAME`), so it refuses a VM or vault that
  took the name since. Without those IDs, the hint names inspection commands only. A hint never
  deletes a disk: only its name identifies it. Inspect a disk that stays with `scuro disk ls`.
- Over SSH, the status of `ssh` cannot tell a command's own exit status from a lost connection,
  because both can be 255. The command leaves an exit record in the home directory, and `try`
  reads it with a second connection. Without the record the result is unconfirmed: the command
  may not have started, may have run, or may still run. Unless the time limit expired, `try` exits with 1 and shows
  `Status Unknown`. Do not run a command again only because its result is unconfirmed.
- `-t SECONDS` over SSH ends the connection, not the command for certain. `try` still reads the
  record: a record is the command's own status, including 124. Without one the timeout is
  unconfirmed: `timed_out` and `unconfirmed` are true, `ran` is false, `exit_code` is null, and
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
  `path`, `file`, `error`, and `staged` when the copy stays in a folder), `unconfirmed` (true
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
and leaves the rest alone. `-i KEY` names a key for every VM. Give a login only one image
uses in its own `Host NAME.scuro` entry, since `-user` applies to every VM. A
[Debian machine](debian.md)'s login is your own user name, and `scuro ssh` uses it by itself. `scuro ssh -config` prints the block
instead of writing it. Run `-setup` again after moving or reinstalling scuro.
`scuro ssh -setup -remove` takes the block out again (`scuro uninstall` does this too).

**Host keys.** A VM whose key lasts between boots (an imported disk) is pinned on first use in
`~/.config/scuro/known_hosts`. If the key changes, SSH refuses access. After an intentional change,
run `scuro ssh -forget NAME`. `scuro rm NAME` keeps the pin while the VM's disk or vault stays,
because a VM that boots from it again has the same key, and drops it with the VM's last storage. A native guest creates a new key at every boot and uses SSH without this pin.
Use `-no-pin` to disable pinning.

`scuro cp` over ssh runs `scp` on the same connection, so it needs the OpenSSH client here and
`sshd` with sftp in the VM. A VM path is `NAME:PATH` or `USER@NAME:PATH`. Exactly one side is a
VM (copy through this machine to move data between two VMs).

## Pause the workloads

Use the controls to restrict a workload while keeping access to its management tools.
In the terminal dashboard, press `!` to open **Host › Controls**. From the CLI, use `scuro control`.

| Control | What happens | Release it with |
|---|---|---|
| Workload networking | Scuro closes existing connections and rejects new connections. Virtual CPUs continue to run. | Restore networking |
| VM execution | Scuro blocks networking and pauses the virtual CPUs. The VM keeps its memory, scratch, vault, and GPU. | Resume VMs |

```sh
scuro control status
scuro control network block        # and: scuro control network restore
scuro control vms pause            # and: scuro control vms resume
sudo scuro control vms pause -all  # whole host (root only)
```

Both directions ask for confirmation (`-y` confirms in a script). The default scope is **My
workloads**, based on your user. Root can choose the whole host. Pausing adds a traffic block.
Resuming removes that block only after the VM resumes. A separate network block
stays. A personal control cannot override a host-wide one. After the last pause is released,
only VMs that were running when first paused resume. VMs that were already paused stay
paused, and nothing is restarted. A pause also refuses starts, resumes and restarts for that
owner. `scuro stop -force NAME` remains available.

The policy router keeps running. The block covers internet traffic, host services, forwards and VM-to-VM
streams, and closes pending and open streams. Data already sent stays at its destination. Pausing
keeps RAM (it still uses memory) and is not a backup or a disk snapshot. **Queued GPU work may
continue.** The controls survive a daemon restart and are stored privately in
`/var/lib/scuro-daemon/control/state.json`. If that file is damaged, networking and starts stay
blocked until you repair or restore it. Do not delete it to get around a restriction.

## If the daemon restarts

With the default setup, restarting **only the daemon** (`scuro.service`) reconnects the policy router
to the VMs still running under the root helper. VM memory, scratch, vault mounts and processes stay
in place. Open network streams drop, so applications must reconnect. A paused VM stays paused
and a network block stays in force.

Before accepting traffic, the new daemon takes over its listeners, reapplies saved controls,
asks the root helper for the live VMs and checks each one's owner, policy and keys. The saved VM
files cannot override a surviving VM's owner or policy, and the live rules do not replace
the saved policy for the next start. Not everything survives: open sessions,
the network activity, the list of recent refusals and rate counters start over. Byte counters are not saved, so limited
outside traffic stays blocked for the rest of the hour or day (until a restart for a `run`
budget). See [Speed and data limits](policy.md#speed-and-data-limits).

A VM whose record is missing or does not check out stays running but unroutable.
`scuro ps -a` shows the reason. These checks leave VM state and keys unchanged. A restart of
the **helper** or the whole host is different: QEMU stops with the root helper, and VMs must start
again. Keep the CLI, daemon and helper at the same version.
