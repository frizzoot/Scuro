# Compatibility and support

Scuro is in development. Until the first beta version, a command, an option or the output of a command can
change in each release. The [changelog](../CHANGELOG.md) lists these changes. The rules on this page apply from
v0.1.0-beta.1. The files of a host already follow them.

## What stays the same

A script, a policy or a vault that works with one version of Scuro also works with the next one.

| Part | What stays | Protected by |
|---|---|---|
| Commands | The names of the commands and of their options, and what they do | [`names.txt`](../internal/cli/testdata/names.txt), a list that the tests compare with each build |
| JSON output | The names and the types of the fields in the [command reference](cli.md#using-scuro-in-scripts) | [Examples](../internal/cli/testdata/json) that the tests compare with each build |
| Exit statuses | The values in the [command reference](cli.md#using-scuro-in-scripts) | Tests of the commands |
| Tools for AI agents | The names and the inputs of the [MCP tools](agents.md#the-mcp-server). A tool that only reads never starts to change something | `names.txt` |
| Policies and projects | A file that is valid stays valid and allows the same things | Tests with the files of earlier versions |
| Data of the host | Saved VMs, vaults, backups of vaults, imported disks, secrets, images, volumes, kernels, paired hosts, and the settings of the firewall, the limits and the dashboard | [Files of v0.1.0-alpha.1](../testdata/alpha1/README.md) and [of v0.1.0-alpha.4](../testdata/alpha4/README.md) that the tests read |
| Scuro Desktop | An earlier version of Desktop works with a later Scuro | The JSON examples. The tests of Desktop read the same files |

A new version can add a command, an option, a field or a tool at any time. A script must ignore the fields that it does
not know.

## What can change

- **Text for people.** Messages, tables, help, log lines and the screens of the dashboard. Use `-json` in a script.
- **Files of Scuro.** The names and the contents of the files below `/var/lib` and `/etc/scuro`. Use the commands to change
  them. A policy file is yours, and you can edit it.
- **Connections between the programs of Scuro.** Install all programs from the same release. After an upgrade, a VM that
  runs can need a [restart](upgrade.md#running-vms).
- **Experimental parts.** The [table below](#support-levels) names them.
- **Unsafe behavior.** When something is not safe, a release can change it at once. The changelog then says what to do.

## How something is removed

1. A release marks the command, the option, the field or the tool as deprecated. It still works. The changelog names the
   replacement.
2. A later release removes it.

## Newer and older versions

Scuro reads the files of each earlier public version.

An older version of Scuro does not always understand the files of a newer one. It then refuses the file, leaves it as it
is, and names the cause:

```
Error: the saved definition of web cannot be used: it is probably from a newer version of Scuro, with the unknown field "example". Update Scuro to use it, or choose another name for a new VM
```

Do not remove the file. Install the newer version again, and the VM, the secret or the vault works as before. Scuro does
not remove or replace such a saved VM or secret, also when you ask for it. Only `sudo scuro secret reset` removes all
secrets, because it starts an empty store.

What an older version cannot read stays protected. When it cannot read the limits of the host, no VM starts. When it cannot
read if a [network block or VM pause](running-vms.md#block-the-network-or-pause-all-vms) is active, the network of all VMs
stays blocked.

To go back after an upgrade, see [Go back to the previous versions](upgrade.md#go-back-to-the-previous-versions).

## Support levels

- **Supported.** Each release is tested with it. A fault in it stops a release.
- **Experimental.** It works in tests, but not each release is tested with it. It can change or go away. Use data that you
  can lose, or that you have in a backup.

During alpha development, nothing is supported in this sense. The table shows the levels that are planned for the beta
version. A part becomes supported only when it passes the tests on the release itself.

| Part | Planned level |
|---|---|
| CPU VMs on x86-64 Linux | Supported. The [release notes](https://github.com/frizzoot/Scuro/releases) name the tested systems |
| The Debian machine, Workbench and images from your own recipes | Supported |
| Vaults, backups, secrets, projects and policies | Supported |
| Scuro Desktop on Linux, and on Windows 11 with Scuro in WSL2 | Supported |
| CPU VMs in [WSL2](getting-started.md#windows-with-wsl2) | Supported when it passes the same tests as Linux. Experimental until then |
| CPU VMs on [64-bit ARM Linux](getting-started.md#arm-computers) | Supported when it passes the same tests as x86-64. Experimental until then |
| [GPUs](gpu.md) | Experimental |
| [Programs for ARM](images.md#programs-for-arm-on-an-x86-64-computer) in a VM on x86-64 | Experimental |
| [Paired hosts](peers.md) | Experimental |
| [Imported](import.md) VM disks and containers | Experimental |
