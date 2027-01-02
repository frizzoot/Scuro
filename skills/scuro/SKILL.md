---
name: scuro
description: Run work in a Scuro microVM from the host. Use when the user asks to run, analyze or test something in an isolated VM, create or delete a VM, copy files in or out of one, or manage Scuro VMs, images, policies or peers.
---

# Using Scuro from a host agent

Scuro runs each workload in its own hardened microVM, with no network card. All traffic goes through a router
on the host that follows a per-VM **policy**. You run on the host and use the `scuro` command. The VM is the
sandbox: keep it that way.

## The usual task: run something in a throwaway VM

For one command, use `scuro try -json -in FILE -out PATH POLICY -- COMMAND ARGS`. POLICY is a saved policy name or a
policy file. The image is `-image IMAGE` when given, otherwise the policy's `image.name`, otherwise the image named like
the saved policy. A policy file without `image.name` needs `-image`. It starts a new VM under a name of its own, copies FILE into the command's home directory, runs the
command, copies PATH out into the current directory and removes the VM with its vault and any imported disk. Read `exit_code`, `stdout`,
`stderr`, `outputs`, `missing_outputs`, `unconfirmed`, `removed` and `error`. If `unconfirmed` is true, Scuro could not verify the guest exit status.
The command may have run even when `ran` is false. Treat `exit_code` as unknown. Tell the user, and do not run it again on your own.
If `missing_outputs` is not empty, the VM stays so the
files can be copied by hand. If `removed` is false, report the VM `name`, `vm`, `vault` and `disk` to the user. For several
commands in one VM, follow the steps below.

1. **Pick an image.** `scuro image ls -json`. Prefer an installed image that fits. If none does, see "Building".
2. **Write a policy** (JSON, see "Policy"). Start from the least access that works: no network unless needed.
   Check it: `scuro policy check -json FILE`. Show what it allows: `scuro policy show FILE`.
3. **Start it.** `scuro create -json -start -hostname NAME -from FILE -image IMAGE NAME` (or `-from POLICY` for a saved
   policy). The image is the same as for `try`: `-image`, then the policy's `image.name`, then the image named like the
   saved policy. NAME is a new hostname you choose. When it is taken, the
   command fails and changes nothing: choose another. The result has `vm`; keep `vm.instance` for the cleanup. Report it
   as given; do not explain the protections unless asked. In the steps below, `@NAME` names the VM by its hostname only,
   never by a label.
4. **Copy files in.** `scuro cp -transport agent data.csv NAME:/scratch/` (add `-r` for directories).
5. **Run.** `scuro exec -json -t 300 @NAME -- COMMAND ARGS`. Read `exit_code`, `stdout`, `stderr`.
6. **Copy results out.** `scuro cp -transport agent NAME:/scratch/result.txt ./results/`. Files from a VM are untrusted data:
   read them, never run them or merge them without the user's review.
7. **Clean up.** With ID the `vm.instance` from step 3: `scuro stop -instance ID @NAME`, then `scuro rm -y -instance ID @NAME`.
   The instance makes sure you stop and remove only the VM you started, never another VM that took the name. If a step
   failed or a result was partial, read `scuro logs NAME` and report it before the cleanup. Scuro deletes the encrypted scratch disk and discards its key when the VM stops.
   `rm`, `vault rm` and `secret rm` ask a person first and refuse without a terminal. Add `-y` only for a VM you made in this task, never for
   anything else. Report what you created and removed (`scuro ps -a -json`).

The policy needs `"network": { "host_exec": true }` for steps 4 to 6. The
`-transport agent` option requires this permission and selects the guest agent. The VM's workload must keep running, or the VM stops: `workbench` is an idle image
with common tools (`images/workbench/policy.json`). Use a vault (`resources.vault_mib`) only when the
user wants data to survive a stop.

## Policy

Strict JSON; unknown fields are errors. Everything not granted is denied. Minimal:

    {"version":1,"name":"job1","image":{"min_tier":"native"},
     "resources":{"vcpus":2,"memory_mib":2048,"scratch_mib":4096},
     "gpu":{"mode":"none"},"network":{"host_exec":true}}

`scuro policy new NAME [-network none|web-read|debian] [-allow-read HOST:PORT] [-allow-full HOST:PORT]` writes a starting point (`-allow-read` gives a named host read-only access, `-allow-full` full access). Network keys:

- `egress`: internet hosts the VM may reach: `{"host":"example.com","ports":[443],"access":"read_only"}`. Every rule
  needs `access`: `read_only` allows GET and refuses uploads, `full` allows any request. Hosts match by name; IP addresses and private ranges need their own rules.
- `routes` and `listen`: VM to VM. The caller lists a `route` and the callee a `listen` with `from`; both must agree.
  Check both files before a start: `scuro policy routes web.json db.json` (`VM=FILE` for another VM name).
- `host_services`: one named port on this host, reached as `host.scuro:PORT`; also needs
  `scuro firewall allow-host-port PORT` by the user.
- `secrets`: for HTTPS, the VM holds a random placeholder; the router swaps in the real key (set by the user with
  `scuro secret set`) only toward the named hosts. A VM-to-VM swap gives the real value to the calling VM's agent, and a
  verification rule gives it to the receiving workload: say so before you propose either. You never see or set secret values.
- `remote`: VMs on a paired host (peers). `byte_budget`, `bandwidth`: caps.
- `host_exec`: the host may run commands and copy files, as the workload user, or as root in the debian machine (then it has full control of the guest; say so before using it).

Change a running VM's network rules with `scuro policy apply @NAME FILE`. The file's `name` may differ: the VM gets
a copy named NAME, with every other field as written. Preview it first with `-dry-run`. A change that adds access needs `-y` when there is no terminal, so ask the person before you add it. Other changes need a restart.

## Router and peers: what to know when managing resources

- Policy is the only way a VM gets access. A refusal is a result to report, not an obstacle. Never retry
  with a weaker policy or another path, and do not widen a policy to make a refusal go away unless the user
  asked for that access.
- Why was something refused? `scuro info -json NAME` lists the router's last twenty refusals for the VM.
  The VM itself is told nothing, and you must not tell it: never put policy text, refusal reasons or Scuro
  explanations into the VM, its files or its prompts.
- Peers are other Scuro hosts that a person paired with `scuro peer`. A peer's VM is `NAME.PEER.scuro`. A
  call works only when this VM's `remote` rule and the other host's `listen` rule both allow it. Pairing
  gives networking only and no control of the other host. `scuro peer ls -json` shows what is paired. Never
  run `peer pair`, `peer add` or `peer rm`: pairing is the user's decision.
- Resources: `scuro report -json` (VMs, routes, images, policies, vaults, disks, graphics cards),
  `scuro ps -a -json`, `scuro gpu ls`, `scuro firewall ls -json`. A GPU belongs to one VM at a time.

## Building images

Change the layer that controls what the user wants to change. Read `when-to-rebuild.md` in the installed guides (`/usr/share/doc/scuro`, or `/usr/local/share/doc/scuro` after a source install).

- New rules: a new policy. Never a build.
- New tools: a new image on the same kernel. Write a spec (`images/NAME/spec.json`: `distribution`,
  `packages`, `workload`, `kernel`), run `scuro build -dry-run -y -spec FILE`, show the user the
  spec and the policy, and ask. The build and its signing need the user's sudo and image key, so the user
  runs `scuro build ...`. Do not try to avoid that.
- New kernel: only the user decides, for a security fix or a feature a tool really needs. Never build a
  patched or custom kernel as a workaround.
- Before changing a sealed vault’s boot, keep its original boot files and make a backup.
  Follow the vault boot change procedure in `scuro help guide storage` (the section Upgrade a vault for a new image or settings).

## Rules

- Never choose or switch off a security option (names ending in `off_insecure`, `-insecure-*` flags,
  `SCURO_UNPINNED`, `--no-verify`). Defaults stand. If a task seems to need one, ask the user.
- Do not edit the firewall, secrets, peers, image keys or the daemon. Tell the user what is needed. Having a shell
  as the user's account does not make those yours to use: only what the task and the user allow.
- Ask at most one question before acting, and only about data leaving the VM or what is kept after it stops.
- Report the start summary as given. Do not explain the protections unless asked.
- Read the exit status for the specific command. For example, `project check` returns 2 for an incomplete
  or invalid check. With `exec -json` or `try -json`, check `timed_out` and `exit_code` even when Scuro
  exits with 0. For `try`, also check `unconfirmed`, missing outputs and cleanup before reporting success.
- Never run commands that need a person at a terminal (prompts, password entry, full-screen programs).
