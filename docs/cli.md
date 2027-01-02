# Command reference

Use `scuro help` to list commands in the groups of the dashboard screens. For options and examples, run `scuro help COMMAND` or `scuro COMMAND -h`. For a subcommand, include its full name, such as `scuro help image sign`, `scuro help image keygen`, or `scuro help release verify`.

Most commands accept options before or after the VM name and allow one or two leading dashes. For example, `scuro stop web -force` and `scuro stop --force web` both request a forced stop. For `exec` and `ssh`, put Scuro options before the VM name. Arguments after the name go to the guest command.

Run `scuro help guide` to list the installed guides and `scuro help guide NAME` to read one. NAME is the guide's file name without `.md`, such as `scuro help guide storage`. A command's help ends with the guide that explains it. Use `scuro help -all` to include commands used by the installer and services.

## Commands by screen

The commands follow the screens of the dashboard, in the same order as `scuro help`.

| Screen | Task | Commands | Read |
|---|---|---|---|
| Home | Projects | `project` (`create`, `add`, `connect`, `disconnect`, `check`, `show`, `ls`, `accept`, `remove`, `rename`, `delete`, `init`) | [Projects](projects.md) |
| Home | Inventory | `report` | [Running VMs](running-vms.md) |
| Machines | Run and manage VMs | `create`, `try`, `start`, `stop`, `restart`, `pause`, `resume`, `clone`, `rename`, `rm`, `ps`, `info`, `logs`, `console`, `attest` | [Running VMs](running-vms.md) |
| Machines | Run commands in a VM | `exec`, `cp`, `ssh` (`-check`, `-setup`, `-setup -remove`, `-forget`) | [Running VMs](running-vms.md#run-commands-and-copy-files) |
| Network | Check which sites a VM uses | `net activity` | [Running VMs](running-vms.md#check-which-sites-a-vm-uses) |
| Network | Reach a port in a VM | `forward` (`check`, `ls`, `stop`) | [Running VMs](running-vms.md#run-commands-and-copy-files) |
| Network | Host network access | `firewall ls`, `allow-host-port`, `deny-host-port`, `allow-internal`, `deny-internal`, `refresh` | [Host access](host-access.md) |
| Network | Other hosts (experimental) | `peer id`, `enable`, `disable`, `ls`, `pair`, `add`, `rm`, `ping`, `via`, `ssh-key`, `ssh-allow` | [Peers](peers.md) |
| Assets | Images | `build`, `image` (`ls`, `check`, `sign`, `keygen`, `key-status`, `trust-local`, `replace-key`, `recipe`, `pull`, `update`, `rm`, `prune`, `recover`, `reconcile`) | [Images](images.md) |
| Assets | Imported VMs | `import`, `import-oci`, `agent install`, `agent status`, `agent remove` | [Importing](import.md) |
| Assets | Kernels | `kernel ls`, `check`, `verify`, `install` (`-dry-run` previews), `pack`, `refresh-signature`, `build` | [Kernels](kernel.md) |
| Assets | Storage | `storage ls`, `vault` (`create`, `move`, `ls`, `show`, `rm`, `upgrade`, `recover-boot`, `keygen`, `backup`, `verify`, `restore`, `image`), `disk` (`ls`, `rm`) | [Storage](storage.md) |
| Access | Policy | `policy check`, `routes`, `show`, `new`, `save`, `apply` | [Policy](policy.md) |
| Access | Secrets | `secret set`, `ls`, `rm`, `reset` | [Secrets](secrets.md) |
| Access | Who may use Scuro | `user` (`ls`, `add`, `rm`) | [Getting started](getting-started.md) |
| Host | Host checks | `doctor` | [Getting started](getting-started.md) |
| Host | Upgrades | `upgrade` (`-check` lists what is out of date) | [Upgrading](upgrade.md) |
| Host | GPUs | `gpu ls`, `setup`, `take`, `keep`, `give`, `reserve`, `unreserve`, `preflight` | [GPUs](gpu.md) |
| Host | Limits for all VMs together | `limits` (`show`, `set`, `clear`) | [Policy](policy.md#limits-for-all-vms) |
| Host | Block the network of VMs or pause them | `control` (`status`, `network`, `vms`) | [Running VMs](running-vms.md) |
| Other | Terminal dashboard | `dashboard` | [Dashboard](dashboard.md) |
| Other | AI agents | `mcp` | [AI agents](agents.md) |
| Other | Programs that show a VM | `watch`, `terminal` | [Status](running-vms.md#vm-status-for-other-programs), [terminal](running-vms.md#vm-terminal-in-other-programs) |
| Other | Programs that manage this host | `session` | [Many commands over one connection](#many-commands-over-one-connection) |
| Other | Release downloads | `release verify`, `sign` (maintainers) | [Verify a release](release.md) |
| Other | This program | `daemon`, `version`, `completion`, `help`, `uninstall` | [Getting started](getting-started.md) |

## Reading the output

Results start with `OK:`, problems with `Error:` and cautions with `Warning:`. An error may be followed by a `Hint:`
when there is a specific thing to try. Color is used only on a terminal. Green means done, yellow means that something
needs attention, and red means failed. Details are dim. `NO_COLOR=1` turns it off. Results go to standard output, and errors, warnings and hints go to
standard error. While a command waits, it shows progress on a separate line.
`SCURO_NO_PROGRESS=1` turns it off.

In its own messages and tables, Scuro replaces control characters with `?` in text from an archive, an image, a VM or
another host. So such text cannot change the screen. `scuro console` and, on a terminal, `scuro exec` keep the colors and
the cursor movement of a VM. They remove the control sequences that can change your terminal, and full-screen programs
still work. Scuro does not change the output of `scuro exec` to a file, a pipe or JSON, of an SSH session and of
`scuro console -raw`. Do not trust this output.

A start reports what it started, one fact on each row:

```
OK: Started web
    Image       debian
    Release     3
    Kernel      6.18.64-scuro-cpu
    vCPUs       2
    Memory      2.0 GiB
    Scratch     4.0 GiB
    Vault       20.0 GiB
    Host port   22
    Egress      3 rules
    Network     vSock only
    Channel     Secure
    E2E         On
    Encryption  Encrypted
    TPM         Measured
```

A row for something the VM does not have is left out, and a label that repeats (`GPU`, `Host port`) is written once.
The size and rule rows come from the policy. The last five rows are the protections, and they appear for every VM:

| Row | Values |
|---|---|
| Network | `vSock only`, or `None` for an imported OS without the guest agent |
| Channel | `Secure`, `Pending`, `Plaintext`, or `-` without the guest agent |
| E2E | `On` or `Off` |
| Encryption | `Encrypted`, `Plain`, or `-` when the VM has no scratch disk |
| TPM | `Measured`, `Pending`, or `-` without a virtual TPM |

A protection that is off shows `Off` or `Plain` in the warning color.
`Inspect`, `Disk Hash` and `Rollback` rows appear only when they are off. The command waits up to 3 seconds for the
guest to finish booting. `Pending` becomes `Secure` or `Measured` once the guest has booted: `scuro ps -v` and
`scuro attest NAME` show the result.

The same word means the same thing everywhere:

| Word | Meaning |
|---|---|
| running, paused, stopped | A VM's state |
| free, held, dirty, quarantined, host, unbound, unsupported | A graphics card: free to use, in use by a VM, can still have data and is wiped before the next VM, locked after an incomplete setup or cleanup, in use by a driver of the host, without a driver (a VM can use it if its checks pass), or not a [supported GPU](gpu.md#supported-gpus) |
| open, closed, not set up | A host firewall rule, or the firewall itself |
| agreed, blocked | A route that both policies allow, or that one policy does not allow |
| refused | A check failed. The message names the check and gives the next step |
| sealed | A secret or key bound to this machine's TPM |
| wiped | Card memory was cleared after a VM |

## Output standard

This standard is for the output of the commands and for the messages, questions, labels and help of the dashboard. It
follows the rules of Simplified Technical English (ASD-STE100), as far as they apply to a command line. Documentation,
the changelog, release notes and pull request descriptions have [other rules](../CONTRIBUTING.md#writing-rules).

- One topic in each sentence. A sentence has at most 20 words, and an instruction has at most 25. Do not join two
  sentences with a semicolon.
- Use the active voice. A description uses the present tense. An instruction is a command: "Stop the VM", not
  "You should stop the VM".
- One word has one meaning, and one thing has one word. The words are: start, stop, remove, show, run, build, install,
  verify. Do not swap them for launch, kill, delete, display or boot.
- `check` may appear in a command name for a read-only inspection, such as `policy check`, `image check`,
  `kernel check` and `ssh -check`. `verify` is for a signature or a hash. Do not use one for the other.
- A result never says "you" or "your". A question may.
- A row holds one fact. Do not join facts with commas or "and". Use a new row.
- Values come from a fixed list, in this form: `On`, `Off`, `Secure`, `Measured`, `Pending`, `Plain`, `Encrypted`,
  `Running`, `Stopped`, `Paused`. Do not write a state as a phrase.
- Sizes are in `MiB` below 1 GiB and in `GiB` with one decimal above it. A count of rules reads `1 rule`, `3 rules`.
- Use short, aligned labels in Title Case. Put the result first and the next action on a separate line.
- During a wait, name the service, target and time limit. Explain what pressing a key cancels and what continues.
  Give the instruction while it can still help. For example, pressing Ctrl-C during an SSH connection attempt
  leaves the VM running. Cancelling a trial normally starts cleanup.
- For a partial result, name each completed and unfinished step. For an unknown result, show how to check
  the current state before retrying. Never imply a request failed just because the reply did not arrive.
- For a dashboard shortcut, name the screen and selected item. Keep the key's exact case.
  In Machines, `s` requests shutdown. In Access → VM Rules, `s` saves a policy file.

Each kind of line has one form:

| Line | Form | Example |
|---|---|---|
| Result | Past tense of the verb, then the object. Facts go on rows below it | `OK: Stopped web` |
| Nothing done | A statement in the passive | `Nothing was changed` |
| Error | `Cannot` and the verb, or the fact that failed. The reason follows as a second sentence | `Error: Cannot remove the vault. web is running` |
| Warning | The fact that needs attention, then at most one action | `Warning: The scratch disk is not encrypted` |
| Progress | The `-ing` form of the verb, then the object | `Requesting shutdown of web. Waiting up to 30 seconds` |
| Question | A question that ends in `[y/N]`. It may say "you" | `Remove the image debian? [y/N]` |

## Why a VM could not reach something

A program in the VM learns only that a request was refused, and not the reason. The reason stays on the host. `scuro info NAME` lists what
the policy allows and the last twenty refusals the policy router made for the VM (when, where to, which rule), and the
dashboard's detail view explains them. The policy router keeps them only in memory, so they are lost when the daemon
restarts. `scuro net activity NAME` counts
all connections to sites by result, also the ones that worked.

## Using Scuro in scripts

Use `scuro doctor -peers` to include the effective service command, firewall watcher, and helper identity before the first host is paired. [Peering](peers.md)

Lists and checks take `-json` (or `--json`):

| Command | Top-level fields |
|---|---|
| `scuro ps [-a] -json` | `vms`. |
| `scuro build -list -json` | `recipes`, each with `name` and `description`. |
| `scuro build -dry-run -json NAME` | The [build preview](images.md#discover-and-preview-recipes) with `name`, `architecture`, `backend`, `backend_available`, `install`, `release`, `snapshot`, `source_date_epoch`, `packages`, `kernel`, `compression_requested`, `compression`, `programs` (the architecture of the programs, which is not that of the host for [an image with programs for ARM](images.md#programs-for-arm-on-an-x86-64-computer)), `signing`, `workload`, `policy_preview`, `saves_recipe` (whether the build [saves its recipe](images.md#the-saved-recipe-of-an-image)) and `warnings`. |
| `scuro build -backend builder -dry-run -json NAME` | The build preview plus `builder_source`, `builder_security_source` (when the Debian release has security updates) and `builder_policy` for a [portable builder recipe](images.md#build-with-the-isolated-builder-vm). |
| `scuro image key-status -json -name IMAGE` | `name`, `state`, `signer_id`, `has_private_key`, `has_public_key`, `key_pair_matches`, `trusted_for_name`, `action` and `next_command`. A successful query exits 0 even when setup is incomplete. See [local signing keys](images.md#trust-your-local-signing-key). |
| `scuro image ls -json` | `images`, each with `stored_bytes` (the space it uses on the host) and `manifest` for `scuro image rm -manifest`. An image without a readable manifest has no `manifest`. `programs` is `arm64` for [an image with programs for ARM](images.md#programs-for-arm-on-an-x86-64-computer), and other images do not have this field. |
| `scuro image prune -dry-run -json` | `images` that a prune removes, each with `name`, `manifest` and `reason`. Exit status 1 and no output when no image can start, because then the keys are the problem. |
| `scuro vault ls -json` | `vaults`. |
| `scuro disk ls -json` | `disks`, each with `id` for `scuro disk rm -id`. |
| `scuro net activity -json NAME` | `name`, `supported`, `instance` (this start of the VM), `epoch`, `seq`, `since`, `dropped` (rows removed because a list was full), `vm_events` (`too_many_streams`, `rate_limited`, `malformed`) and `entries`, newest first, each with `host` (empty for an invalid name), `port`, `kind`, `code`, `count`, `first_seen`, `last_seen`, `last_seq` and `can_allow_read` (`scuro policy apply -allow-read` can add a rule for it now). [The codes](running-vms.md#check-which-sites-a-vm-uses). When the running service is older than this command, `supported` is false, the other fields are missing and the exit status is 1. |
| `scuro watch -json NAME` | One object in each line, each with `schema_version`, until the VM stops. [The records](running-vms.md#vm-status-for-other-programs). |
| `scuro terminal -json NAME` | One object in each line, each with `schema_version`, until the program in the terminal ends. [The records](running-vms.md#vm-terminal-in-other-programs). |
| `scuro session -json` | One object in each line, each with `schema_version`, until standard input closes. [Many commands over one connection](#many-commands-over-one-connection). |
| `scuro forward ls -json` | `forwards`. `listen` and `key_file` are `-` when systemd did not say how the forward was started. A warning gives the reason. |
| `scuro forward check -json NAME PORT` | `name`, `port`, `code`. Reports `ok`, `denied`, `connect_failed` (guest transport), `service_unavailable` (guest socket), `unconfirmed` (guest did not report a result), or `rate_limited`. Exit status 0 on `ok` and 1 on other outcomes. |
| `scuro firewall ls -json` | `host_ports`, `internal_ranges`. |
| `scuro doctor -json` | `os`, `kernel`, `ok`, `findings` (each with `level`: `ok`, `warning` or `error`, `group`: `required`, `image-builds` or `optional`, a `message`, and sometimes a `hint`). |
| `scuro upgrade -check -json` | `up_to_date` (no component is out of date), `outdated`, `unknown` (not compared) and `ready` (counts), `offline`, and `items`, one for each component: `component` (`programs`, `kernel`, `images`, `gpu` or `machines`), `name`, `label`, `state` (`current`, `outdated` or `unknown`), `installed`, `available`, `reason`, `action` (`none`, `install`, `rebuild`, `restart`, `upgrade_vault` or `manual`), `ready`, `waits_for`, `needs_restart`, `command` and `note`. An image that only the isolated builder can build again has `rebuild` with its `state` (`rebuildable`, `needs_review` or `blocked`), `recipe`, `problems`, `review`, `snapshot`, `newer_snapshot`, `new_packages`, `kernel_sha256`, `agent_sha256`, `signer`, `changes` and `used_by` ([details](upgrade.md#rebuild-review-in-other-programs)). Exit status 3 if a component is out of date. With `-image`, `up_to_date` is `false` and the exit status is 1 if the image cannot be compared. |
| `scuro start`, `restart`, `stop`, `pause`, `resume`, `rm` with `-json` | `action`, `name` (hostname) and, on start, `vm` as in `ps -json`. `restart` is successful only if Scuro sees that the VM started again. A failed action normally writes only to standard error and exits with status 1. |
| `scuro rm -dry-run -json VM` | Removal review with `verdict`, `reason` and affected resources. A refused or unknown verdict still produces JSON on standard output and exits with status 1. |
| `scuro clone -json VM LABEL` | `action`, `name` (the copy's hostname), `definition` when saved, `label`, `source` (the hostname of VM), with `-project` the `project`, and with `-start`, `vm`. With `-dry-run`: also `dry_run`, `source_definition`, `image`, `policy` (of the copy), `login_keys` (how many public SSH keys are copied), `rules_differ` (VM runs with other rules than its saved ones, and the copy gets the saved ones), `plan` (as for `start -dry-run`) and `base` for `-base`, and no `vm`. |
| `scuro rename -json VM LABEL` | `action`, `name` (the hostname), `old_label`, `label`. |
| `scuro policy check -json FILE...` | `files`, each with `file`, `valid`, `name` or `error`. Exit status 1 if any file is invalid. |
| `scuro policy routes -json [VM=]FILE...` | `policies` (`vm`, `file`), `routes` (`from`, `to`, `port`, `status`, `note`, `fix`, `fix_file`, `local_ports`), and the counts `agreed`, `blocked`, `unknown`, `remote`. Exit status 1 if a route is blocked. |
| `scuro project check -json [PROJECT]`, `scuro project show -json [PROJECT]` | `project` with `name`, `path`, `status`, `reason` when the status is `Incomplete` (`no_members`, `policy_unreadable` or `policies_changing`), `routes` (how many the project lists), `members` (each with `name`, `kind` `vm` or `file`, `file`, and `problem` when its policy cannot be read) and `checks` (each with `check` `route` or `host_exec`, `from`, `to`, `port`, `listed`, `found`, `result` and `note`). See [Projects](projects.md#use-the-result-in-a-script) for the exit codes. |
| `scuro project add`, `remove`, `connect`, `disconnect`, `accept` with `-json` | `action` (such as `project add`), `project`, `path`, `member` for `add` and `remove`, `dry_run`, `changed`, `added` and `removed` (routes with `from`, `to`, `port`), `host_exec_on` and `host_exec_off` (members), `policies` (each with `member`, `file`, `when`: `now`, `next_start` or `file`, `changes` and `saved_changes`), and `blocked` (routes that do not work). For `remove` also `stays`: `both_policies`, `member_policy`, `host_exec`, `unknown`, `also_in`, `also_in_unknown`. With `-dry-run` also `base` (for `-base`). Without it, `project_check` is the status after the change. |
| `scuro project create -json NAME`, `scuro project rename -json PROJECT NEW-NAME` | `action`, `project`, `path`, and for `rename` the `old_project`. |
| `scuro project ls -json` | `projects`, each as for `project check`, and `issues` for projects that could not be read. Every list is `[]` when it is empty, never `null`. |
| `scuro project delete -dry-run -json NAME` or `-y -json` | Review with `project`, `folder`, `deleted`, kept files and VMs, permissions and issues. The preview includes `base`. See [Delete a project](projects.md#delete-a-project). |
| `scuro policy show -json FILE`, `scuro info -json NAME` | `policy` and `hash` for the first command. `name` and `info` for the second command. |
| `scuro policy show -json @HOSTNAME` | `policy` (the complete current policy), `hash`, `name`, `running`, and `saved_differs` (the policy saved for the next start is different). |
| `scuro policy save -json @HOSTNAME FILE` | `action`, `name`, `running`, `image` and `file`. |
| `scuro vault restore -json -identity KEY NAME BACKUP` | `vault` with the restored vault identity. Omit `-image` when using `-json`. |
| `scuro exec -json NAME -- COMMAND` | `name`, `exit_code`, `timed_out`, `stdout`, `stderr`, `truncated`. |
| `scuro report -json` | Schema version 2. `summary` rows with `resource`, `count`, `scope`, `detail`, `complete` and, when a part could not be read, `problem`. `missing` lists the parts not read. Without `-summary`, one list per kind of resource, `[]` when empty. A blocked route has `fix`, the smallest change, and `fix_vm`, the VM whose policy needs it. A route whose other end this account cannot read has status `Unavailable` and `unavailable` set to `to` (destination) or `from` (caller). A host access request that a wider firewall range allows has `covered_by` with that range. A forward with `needs_key` true asks each request for its key, and `scuro forward ls -json` names the file. With `needs_key` false, any program on the host can use the forward. Without the field, Scuro could not read which one it is. A row with `complete` false has an unknown count, not zero. Exit status 0 when the machine, image, vault and disk lists were read. |
| `scuro secret ls -json` | `secrets` (names, types, versions, never values) and `locked`: the store cannot be opened, so the list can lack secrets. |
| `scuro attest -json NAME` | `name` and three objects with different evidence. `quote` is what the virtual TPM signed: `verified`, `problems`, `instance` (this start of the VM), `pcr_index`, `pcr` and `events`. `image` compares it with the signed files: `result` (`matched`, `failed` or `skipped`), `problems`, `name`, `manifest`, `kernel` (`cpu` or `gpu` when the policy selects a kernel of the host, else empty) and `kernel_sha256`. `host` is what the policy router says now: `policy` and `key_exchange`. `image` and `quote` are separate checks, so `image.result` can be `matched` when `quote.verified` is false. Exit status 0 when `quote.verified` is true and `image.result` is not `failed`. |
| `scuro limits show -json` | `vcpu_limit` and `memory_mib_limit` (0: no limit), `vcpus_allocated` and `memory_mib_allocated` (what the policies of all running and paused VMs give to their guests) and `vms`. `scuro report -json` has the same object in `limits`, or does not have it when it could not be read. |
| `scuro control status -json` | `all` (the whole host), `network` and `vms` (what this scope asked for), `releasing` (a resume that is not complete), `host_network` and `host_vms` (what root asked for), `traffic_blocked` (the result for networking), `durable`, `problem`, `unknown` (VMs without a known owner) and `vm`, each with `name`, `state`, `gpu`, `managed`, `resumes` (true if the VM ran before the pause and runs again after it), `network_blocked` (the network of this VM alone is blocked), `network_by_root` (only root can restore it) and `problem`. Fields that are empty can be missing. |
| `scuro vault backup -json NAME` | `action`, `name`, `vault_id`, `mib`, `file`, `recipient_fingerprint` (of the public recovery key), `boot` (`image`, `manifest_digest` and `cmdline` that the vault is sealed to, or null when not recorded) and, with `-with-image`, `image_file`. When only the image build was not saved, the exit status is 1 and the object has `"outcome": "partial"`, `completed` and `failed_step` (`image`) in place of `image_file`. When there is no backup: nothing on standard output, and the exit status is 1, or 130 after an interrupt. |
| `scuro control network block -y -json`, and `restore`, `control vms pause` and `resume` | `action`, `complete`, `error` and `control`, the state after the change in the form of `control status -json`. When a change is not complete, the exit status is 1, `error` has the reason and `control` shows each VM. With a VM: also `name` and `instance`, and `control` has that VM alone. |
| `scuro version -json` | The build: `version`, `revision`, `source_state`, `go_version`, `goos`, `goarch`, `sha256` and `agent_sha256`. `capabilities` lists the names of the optional features that this Scuro has, sorted. A program should look for the name it needs, not compare versions. Scuro v0.1.0-alpha.1 has no such list. |
| `scuro policy apply -json VM FILE` | `name` (the VM), `live`, `changes`, `closed`, `hash`, `save_failed`, `saved_differs`, `saved_changes` (how the policy saved for the next start changes; empty when the save failed), `live_only`, `dry_run`. `-allow-read HOST:PORT` in place of FILE gives the same fields. `saved_differs` is only for `-dry-run`: applying changes the policy for the next start. `live_only`: the change cannot be saved for the next start, because its owner has no saved definition of the VM. With `-dry-run` also `base` (for `-base`), and `only_removes` and `saved_only_removes`: true only when Scuro verified that `changes` or `saved_changes` add no access. |
| `scuro cp -json SOURCE... DEST` | `action`, `name` and `transport` (`agent` or `ssh`), when every file was copied. SSH asks no questions with `-json`. |
| `scuro exec -check -json NAME` | `name` and `ready`. When `ready` is false, also `reason`, and the exit status is 1: `not_allowed` (no guest agent, or the policy has no `host_exec`), `not_ready`, `stopped` (or the VM started again) or `unsupported` (the guest agent is too old, also for a terminal with `-tty`). |
| `scuro create -json LABEL` | `action`, `name` (the hostname), `label`, `definition` when saved, `policy_file`, `image`, with `-project` the `project` and its `project_check`, and with `-start`, `start` and `vm`. `forget_on_stop` is true with `-forget-on-stop`, and `reuse` is `vault` or `disk` with `-reuse-vault` or `-reuse-disk`. With `-dry-run`: also `dry_run`, `policy` and `plan`, and no `vm`. |
| `scuro try -json POLICY -- COMMAND` | `action`, `name`, `instance`, `policy_file`, `image`, `ran`, `exit_code` (null when the command did not run or its result is unconfirmed), `timed_out`, `interrupted`, `stdout`, `stderr`, `truncated`, `outputs`, `missing_outputs`, `unconfirmed` (the end of an SSH command could not be confirmed), `vm`, `vault`, `disk`, `removed`, and `error` when a step failed. Exit status 0 when the Scuro steps worked, whatever the command's status. |
| `scuro start -dry-run -json NAME` | `plan` includes image, kernel, driver, vault sizing and capacity. A shortfall appears in `plan.capacity.problems` and gives exit status 1. A create preview without `-start` only warns. |

- Inventory and check commands normally include `schema_version` (1, or 2 for `scuro report`).
  `scuro version -json` omits it. Use `capabilities` to check for supported features.
  Within a schema version, Scuro can add fields. Removing or changing a field increases the version.
- A list with nothing in it is `[]`, never missing.
- In a VM record, `name` is the hostname and `label` the label, or the hostname when the VM has none. A script
  should name a VM as `@HOSTNAME`, which never matches a label.
- JSON goes to standard output. Warnings and errors stay on standard error as text.
- `scuro create -connect` cannot write JSON: it logs in, in the terminal. Its exit status is the SSH session's status.
- `scuro create -json` and `scuro clone -json` save the VM, then join the project and start it when asked. When a later
  step fails after the save, the exit status is 1 and standard output holds a partial result instead of the success
  object: the same fields with `"outcome": "partial"`, `completed` (the steps confirmed done: `save`, `join`, `start`),
  `failed_step` (`join` or `start`) and, with `-project`, `project_requested`. `project` is set only after the VM joined.
  There is no `vm`, so do not wait for a guest. `"outcome": "unknown"` means the daemon gave no answer to the failed
  step: check `scuro ps -a` before you try again. Standard error shows what exists now and the command to run next. Read the exit
  status first: a success object has no `outcome`.

  ```json
  {"schema_version": 1, "action": "create", "name": "api", "label": "api", "outcome": "partial",
   "completed": ["save"], "failed_step": "join", "project_requested": "lab"}
  ```
- `scuro project connect -json` and `disconnect -json` can stop after one policy changed. The exit status is then 1 and
  the object has `outcome` (`partial`, or `unknown` when the daemon gave no answer), `completed` (such as
  `["policy:db"]`) and `failed_step` (`policy:NAME` or `project`). When nothing was changed, there is no object.
- Piped, `scuro ps` prints one line per VM starting with the name, then `key=value` fields (`cid= pid= gpus= image= up=
  channel= scratch=`). New fields are added only at the end, so existing scripts continue to work.
- `scuro exec` returns the command's exit status (124 after `-t`). With `-json` it returns 0 when the command ran and puts
  the command's status in `exit_code`. `scuro try` returns the command's status when the command fails, and 1 when the
  command succeeds but a copy or the removal of the VM failed. With `-json` it returns 0 when every Scuro step worked.
  `scuro ssh NAME COMMAND` and `scuro cp` return the status of ssh.

These exit statuses apply unless the command specifies other values.

| Status | Meaning |
|---|---|
| 0 | Done |
| 1 | Failed. The message on standard error gives the reason |
| 2 | Wrong usage: unknown command, flag or argument count |
| 3 | `scuro upgrade -check` only: a component is out of date |

### Many commands over one connection

A program that manages a host over SSH often needs many `scuro` commands at the same time, and a separate login for each
command takes time. `scuro session -json` runs all commands over one connection. No shell interprets their arguments.
Each command runs as a separate `scuro` process with the rights of the account, so a session gives the account no
additional rights.

The program writes one JSON object in each line. `id` is a number that the program chooses. It can use the same number
again after the `end` record.

| Request | Meaning |
|---|---|
| `{"id":1,"run":["ps","-json"]}` | Run `scuro ps -json`. The command has an empty standard input |
| `{"id":2,"run":["watch","-json","-stdin-cancel","@web"],"input":true}` | Keep the standard input of the command open until `close` |
| `{"id":3,"run":["stop","-json","@web"],"keep":true}` | Let the command finish when the connection ends. Use it for a command that changes something |
| `{"id":2,"data":"bHMK"}` | Send this to the standard input of the command. `data` is base64 |
| `{"id":2,"close":true}` | Close the standard input of the command |
| `{"id":1,"kill":true}` | End the command at once |
| `{"id":4,"file":{"name":"policy.json","data":"e30K"}}` | Make a file for a later command. `data` is base64. Only the account can read the file, and `close` deletes it |
| `{"id":4,"file":{"name":"spec.json","data":"e30K"},"keep":true}` | Make a file for a `scuro build -spec` that runs outside this session, such as in a terminal. The file stays when the connection ends. The build deletes it when it finishes, and `close` deletes it earlier |
| `{"id":5,"folder":true}` | Make an empty directory for a copy. Only the account can use the directory, and `close` deletes it |

Scuro answers with one JSON object in each line.

| `record` | Meaning |
|---|---|
| `ready` | The first record, with the `user` and the `uid` of the account |
| `output` | A part of the output of the command `id`, in `stdout` or `stderr`. The text is in base64 |
| `stored` | The file or the directory `id` was made. `path` is its path on this host |
| `end` | The command `id` ended. `exit` is its exit status, or -1 after a signal. Without `exit`, a file or a directory was deleted, or the request had no effect and `error` says why |

A login script can print text before the first record. Ignore each line before `ready`. At most 32 commands run at the
same time. At most 32 files and directories exist at the same time, and 32 files with `keep` can wait for their builds.
After a day, Scuro deletes a file that no build used. A request has at most 2 MiB. A request that is not valid ends the
session with exit status 2.

When standard input closes, the session closes the standard input of each command, and sends `SIGTERM` to the commands
without `keep` and without an open input. After 15 seconds, it ends all commands without `keep`. When the last command has
ended, it deletes its files and directories, except the files with `keep`. An update of Scuro does not end an open
session. The next command in the session then uses the new version.

To copy files between the other computer and a VM, the program first copies them to a directory on this host. It uses a
separate connection for this, so that a large copy does not delay the session. `scuro session -unpack DIR` reads a tar
archive from standard input and makes its files and directories in DIR. It replaces nothing and refuses links. With
`-bytes N`, it fails if the disk has no space for N bytes, or if the files are larger than that. It always leaves 1 GiB
of the disk free. `scuro cp` then copies the files from the directory to the VM. For the other direction,
`scuro session -pack DIR` writes such an archive to standard output.

## Environment

These variables change what the `scuro` command does. Settings of the installer are in
[Install settings](getting-started.md#install-settings).

| Variable | What it does |
|---|---|
| `NO_COLOR=1` | Writes output without color |
| `SCURO_NO_PROGRESS=1` | Writes no progress line while a command waits |
| `SCURO_POLICY_PATH=DIR:DIR` | Looks for a policy by name in these directories first, before `~/.config/scuro/policies` and `/etc/scuro/policies` |
| `SCURO_DASHBOARD_READONLY=1` | Opens the dashboard in read-only mode, the same as `scuro dashboard -read-only` |
| `SCURO_KERNEL=FILE` | Uses this custom kernel for `scuro build` and `scuro import-oci`, in place of the installed kernel |
| `SCURO_KERNEL_DIR=DIR` | Builds kernels in this directory, in place of `~/scuro-kernel` |
| `SCURO_UNPINNED=1` | Builds images from the live package archive, the same as `scuro build -unpinned`. The image is not reproducible |
| `SCURO_IMAGE_KEY=FILE` | Use this key instead of the local signing key to sign the NVIDIA driver volume built by `scuro gpu setup` |

## Shell completion

The installer registers completion in the standard system directories.
Bash with the `bash-completion` package, Zsh with `compinit` enabled, and
Fish can load it in new terminals.

In an open Bash terminal or a shell without `bash-completion`, run:

```bash
source <(scuro completion bash)
```

For a manual Zsh install, add `~/.zfunc` to `fpath` before running
`compinit` in `~/.zshrc`.

```zsh
mkdir -p ~/.zfunc
scuro completion zsh > ~/.zfunc/_scuro
```

For a manual Fish install, put the script in your completions directory.

```fish
mkdir -p ~/.config/fish/completions
scuro completion fish > ~/.config/fish/completions/scuro.fish
```

Press Tab after `scuro` to see commands, or after a dash to see options for the
command you are typing. For example, `scuro control network <Tab>` offers
`block` and `restore`, `scuro start <Tab>` offers stopped VMs, and
`scuro create -image <Tab>` offers installed images. Commands also complete policy,
vault, disk, peer and secret names, GPU addresses, and local file paths where
those arguments apply. Commands and flags still complete while the daemon is
offline. If you generated a script manually, regenerate it after updating
Scuro so it stays current.

## The daemon

The `scuro` service runs `scuro daemon`. Use `scuro daemon -h` to list its flags.
By default the daemon reads `/etc/scuro/users` again when it changes. Use
`sudo scuro user add NAME` or `sudo scuro user rm NAME` to manage access.

For service flags such as `-require-secret-seal`, `-no-inspect` and the `-insecure-`
options, review the [security effects](security.md#switches-that-turn-protection-off) first.
Check `systemctl cat scuro.service` for the installed path and arguments.
Use `sudo systemctl edit scuro.service` to create a drop-in. To replace the command,
clear `ExecStart=` in `[Service]` and then set it to the complete command with the
required flags. Keep `-peers` if it is there. Then restart the service.

## Diagnose a running VM

`scuro ps` shows two different facts: the health of the guest, and if the guest agent
accepts commands. The second one is in the EXEC column and in `exec_state`. It can be
ready, pending, disabled by policy, paused, unavailable without a guest agent, or unknown
when the guest agent gives no answer. It does not show that a service in the VM is ready.

```sh
scuro exec -check -wait 60 demo &&
scuro exec -no-stdin -t 10 demo -- id
```

The first command waits at most 60 seconds. If the VM stops or starts again during this
time, the wait ends. It does not run a program in the VM. If the guest agent does not know this check,
rebuild the image with the current guest agent before using `exec -check`.
Use `scuro logs -n 20 demo` if its workload exits. Use `scuro ssh -check demo`
for SSH and `scuro forward check -json demo 3389` to test whether the guest accepts TCP connections on port 3389.
In the dashboard's forward picker, press `c` to check the selected guest
service without opening a local forward.

`scuro info -json NAME` has the hash of the current policy, the hash of the saved policy,
and the changes at the next start. The dashboard shows both policies in the details of the
VM. Some changes, such as another kernel, need `scuro vault upgrade NAME` while the VM is
stopped. More memory or a larger vault does not need this. Before a start, Scuro can only
warn about such a change. The root helper does the real check when the VM starts.

`last_stream` is the last connection that the router opened. Recent failures have a `kind`
(egress, peer, route, host_service or inspection) and a `code` such as `denied`,
`resolve_failed` or `connect_failed`. A connection can open and still get an HTTP 403 from
the server. The router cannot see this answer in an encrypted connection. The daemon keeps
this history only in memory, so it is lost when the daemon restarts.

If a card is quarantined, `scuro gpu ls` shows the reason. Read the journal with
`sudo journalctl -u scuro-helper`. No VM can use the card before you
[finish the cleanup](gpu.md#memory-wipe).
