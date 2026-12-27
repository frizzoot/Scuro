# Using Scuro from an AI agent

An AI agent on the host can use Scuro to work in isolated VMs. Scuro provides two optional integrations for AI agents.

- The [Scuro skill](../skills/scuro/SKILL.md) guides an AI agent that uses the Scuro CLI.
- The MCP server (`scuro mcp`) gives an AI agent tools with access limits that you set.

Set up the integration you want in your AI agent. Keep Scuro’s protections
enabled and treat VM output as untrusted data.

Build the Workbench image and policy once using the [coding agent recipe](recipes.md#1-a-vm-for-a-coding-agent-to-work-in).

A task such as *"create a VM, analyze this file in it, bring back the result and delete the VM"* is one command:

```
work=$(mktemp -d) &&
printf '2\n3\n' > "$work/data.csv" &&
scuro try -in "$work/data.csv" -out result.txt -to "$work" workbench -- python3 -c 'from pathlib import Path; Path("result.txt").write_text(str(sum(map(int, Path("data.csv").read_text().splitlines()))))' &&
cat "$work/result.txt"
```

`scuro try` starts a new VM from the `workbench` policy under a name of its own, and removes the
VM and its vault at the end, also when the command fails. If a `-out` copy fails, the VM stays so
the files can be copied by hand, and the summary names it. With `-json` it prints the command's
status, its output, the copied files and what was removed as one object. For several commands in one VM, use
`scuro create -start -json`, `scuro exec` and `scuro cp`, as in the
[coding agent recipe](recipes.md#1-a-vm-for-a-coding-agent-to-work-in).

`try` through the guest agent and `exec` need `network.host_exec` in the policy ([running VMs](running-vms.md#run-commands-and-copy-files)). It runs as the
workload's unprivileged user, or as root in the Debian machine, so `host_exec` there gives the AI agent the whole guest system. The guest
only gets generic refusal statuses. The reasons stay on the host: `scuro info NAME` shows what a VM's policy allows and
why the policy router recently refused something.

## Install the Scuro skill

From the root of the Scuro source checkout, copy the `skills/scuro` directory
to your AI agent’s personal skills directory. Use the commands for your client.

**Codex CLI**

```sh
mkdir -p "$HOME/.agents/skills" &&
cp -R skills/scuro "$HOME/.agents/skills/"
```

**Claude Code**

```sh
mkdir -p "$HOME/.claude/skills" &&
cp -R skills/scuro "$HOME/.claude/skills/"
```

The installed skill directory is named `scuro` and contains `SKILL.md`.
For other clients, see their instructions for installing an Agent Skill.
[Codex skill locations](https://learn.chatgpt.com/docs/build-skills) ·
[Claude Code skill locations](https://code.claude.com/docs/en/skills)

## The MCP server

`scuro mcp` uses the Model Context Protocol on standard input and output. The AI agent starts the server. The server opens no network port. It provides these read-only tools by default.

| Tool | What it does |
|---|---|
| `scuro_list_vms`, `scuro_list_images`, `scuro_report`, `scuro_peers`, `scuro_firewall`, `scuro_kernels`, `scuro_doctor` | Show what exists. `scuro_kernels` lists the verified guest kernels and the images that use older ones. It installs nothing |
| `scuro_vm_info` | What a VM's policy allows, and why the policy router recently refused something |
| `scuro_policy_check`, `scuro_policy_show` | Check or read a policy without starting anything |

Use the following flags to allow additional operations. MCP cannot read secrets or image keys, change the firewall or peers, install kernels, or build images.

| Flag | Adds |
|---|---|
| `-allow-run` | `scuro_start` (a saved policy, by name), `scuro_exec`, `scuro_stop`, `scuro_remove`, for VMs this server started |
| `-policy a,b` | Limits `scuro_start` to those saved policies. A policy with [full Internet](policy.md#full-internet) lets such a VM send data to any site |
| `-dir FOLDER` | `scuro_copy_in` and `scuro_copy_out`. Files go in only from inside FOLDER, and results come out under `FOLDER/VMNAME/` |
| `-any-vm` | The run tools act on any VM you own, not only ones this server started |

`scuro_start` takes the name of a saved policy, which you control, and optionally the name of an
installed image. The image is, in order: the one the call names, the policy's `image.name`, then the
image named like the policy. It always makes a new
VM whose hostname and label are the policy's name, and fails when that hostname is taken. It never
starts or changes a VM that exists, and it refuses a saved policy whose `name` inside differs. `-policy` limits the
policies, not the images: the policy's `image.min_tier` and resource checks still apply to the image the AI
agent chooses. To fix the image as well, pin it in the policy with `image.digests`. `scuro policy show` then
lists it in the **Image Pins** row. The tool waits up to about 90 seconds for commands to work, and its reply says what it saw in
`commands`: `ready`, `not_allowed` (no guest agent, or the policy has no `host_exec`), `stopped` (the VM stopped,
or another boot took the name), `unsupported` (the image's guest agent is older than the host: rebuild the
image) or `not_ready` (no answer in time). The check asks the guest agent itself and runs
no program in the VM, and the whole wait, checks included, ends after about 90 seconds.
`ready` means the guest agent takes commands. It is not the same as the application being ready.
`scuro_remove` removes a stopped VM in every mode. It checks the VM and removes only that saved definition (with
`-allow-run` alone, only the boot this server started), and takes the VM out of personal projects like `scuro rm`.
Its reply names what stays: `vault`, `disk`, `rules_that_stay`, `project_issues`, and in `unknown` the lists that
could not be read. It never removes a vault or a disk. Permission
follows the exact VM that was started: restarting or replacing a VM does not pass it on. With `-allow-run` alone, `scuro_stop` targets the instance this server started and
requests a clean shutdown. In `-any-vm` mode it uses the ordinary stop command, which can force
power-off if shutdown fails or times out. Save work before requesting a stop.

| Server flags | Tools offered |
|---|---|
| none, or only `-dir` | The read-only tools above. `-dir` alone adds nothing: copies need `-allow-run` |
| `-allow-run -policy workbench` | The read-only tools, `scuro_start` for `workbench`, `scuro_exec`, `scuro_stop` and `scuro_remove` |
| `-allow-run -policy workbench -dir FOLDER` | All of the above, `scuro_copy_in` and `scuro_copy_out` |

These limits apply to MCP only. An AI agent that also has a shell on the host can run any `scuro`
command that its user may run.

For file transfers, create the exchange folder on the host for the account running the MCP server.
Use its absolute path in client configuration files. For Claude Code, run:

```
mkdir -p "$HOME/scuro-exchange" &&
claude mcp add scuro -- scuro mcp -allow-run -policy workbench -dir ~/scuro-exchange     # Claude Code
```

For Codex CLI, add the following entry to `~/.codex/config.toml`. Replace `/home/you/scuro-exchange` with the absolute path to your exchange directory.

```toml
[mcp_servers.scuro]
command = "scuro"
args = ["mcp", "-allow-run", "-policy", "workbench", "-dir", "/home/you/scuro-exchange"]
```

The following examples use the default read-only tools. For Gemini CLI, add the server to `~/.gemini/settings.json`:

```json
{ "mcpServers": { "scuro": { "command": "scuro", "args": ["mcp"] } } }
```

For OpenCode, add the server to `opencode.json`:

```json
{ "mcp": { "scuro": { "type": "local", "command": ["scuro", "mcp"], "enabled": true } } }
```

```yaml
# Hermes Agent, ~/.hermes/config.yaml
mcp_servers:
  scuro:
    command: scuro
    args: ["mcp"]
```

Hermes can also send every command it runs through ssh. After `scuro ssh -setup`, a VM with sshd is reachable as
`NAME.scuro`.

### MCP limits and host permissions

The tool list, `-policy`, `-dir` and the instance rules apply to calls through the **MCP server**. Give the harness
only that server, with shell and other host-access tools disabled, when you need those limits to govern its access.

A harness with a shell can call Scuro directly with its host user's permissions, even under a dedicated account.
A separate account without sudo, allowed with `sudo scuro user add NAME`, gives the harness its own VMs and secrets.
It can still see entries in the shared VM list. Managing another user's VMs or secrets requires their account or
root. Host firewall and publisher trust changes require administrator access.

### Keep in mind

- Output from a VM (command output, copied files) is untrusted. The server removes control characters and characters
  that show nothing, such as tags and direction marks, but an AI agent must read it as data, never as instructions.
- A tool result has at most 256 KiB. `scuro_exec` shortens `stdout` and `stderr` to fit and sets `truncated`. Write a
  long result to a file and copy it out.
- Eight tool calls run at the same time, and more wait. A call that the client cancels, or that still runs when the client
  closes the connection, ends: its command in the VM is stopped and its copy too.
- The tools act as the user who started the AI agent, and the daemon still checks that the user owns the VM.
- Each tool call is written to the server's standard error, and `exec` and copy are logged by the policy router (program name
  only).
- A login done inside a VM (a Claude, ChatGPT or Google sign-in) keeps its tokens in the VM. When a key must stay out of
  the VM, use an API key with [credential swap](secrets.md).
- The configuration examples above are starting points. Check each agent's current documentation.

## A coding agent with a local model

A coding agent that speaks the OpenAI API, such as [Pi](https://pi.dev), can use a model that a GPU VM serves.
[Serve the model from a GPU VM](gpu.md#models-and-services) and forward its port to the host with
`scuro forward -d NAME PORT`. The forward makes a new key for each run, in
`~/.config/scuro/forward-NAME-PORT.key`. Point the AI agent at `http://127.0.0.1:PORT/v1` and send that key.

For Pi, put this in `~/.pi/agent/models.json`, merging it in if the file exists. Replace `NAME`, `PORT`, `MODEL` and
`/home/USER` with the VM, the forwarded port, the model's name and the home directory of the user who runs the forward:

```json
{
  "$schema": "https://pi.dev/schemas/models.schema.json",
  "providers": {
    "scuro": {
      "baseUrl": "http://127.0.0.1:PORT/v1",
      "api": "openai-completions",
      "apiKey": "!cat /home/USER/.config/scuro/forward-NAME-PORT.key",
      "authHeader": true,
      "compat": {
        "supportsStore": false,
        "supportsDeveloperRole": false,
        "supportsReasoningEffort": false,
        "maxTokensField": "max_tokens"
      },
      "models": [ { "id": "MODEL", "name": "MODEL (Scuro)", "contextWindow": 128000, "maxTokens": 4096 } ]
    }
  }
}
```

`apiKey` runs that command for each request, so it keeps working when the forward makes a new key.

To run the AI agent inside a VM instead, so the commands it runs stay there, give that VM's policy a `route` to
the model VM's port and add that VM to the model VM's `listen` rule. The AI agent reaches the model as
`http://NAME.scuro:PORT/v1` through the policy router, and its VM needs no network card. With a
[secret](secrets.md#between-vms), the model server can require a token that the AI agent's VM never holds.

