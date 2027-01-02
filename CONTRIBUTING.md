# Contributing to Scuro

This page tells you how to build Scuro, where the code is, how to test a change and
which writing rules apply. Read the [Contributor License Agreement](#contributor-license-agreement-cla)
at the end before you send a change.

## Build and check

Run `make check` from the repository root before you send a change. It builds the
programs, checks formatting, runs `go vet`, the unit tests, the tests again under the
race detector, and a syntax check of every shell script. It needs Go, `git` and a C
compiler for the race detector, but no root, KVM or network.

`make build` puts the three programs in `bin/`: `scuro` (the command, dashboard and
daemon), `scuro-helper` (the privileged helper) and `scuro-agent` (PID 1 in a guest).
Commands that only read files work from `bin/` without an installation, for example
`bin/scuro policy check FILE`, `bin/scuro policy show FILE` and `bin/scuro help`.
Commands that start or change VMs need an installed Scuro: run `sh packaging/install.sh`
as your regular user on a test host. [Environment](docs/cli.md#environment) lists the
variables that change what the command does.

## Where the code is

- `cmd/scuro` is only the program's `main`. It connects the dashboard to the command
  line and starts `internal/cli`.
- `internal/app` decides what Scuro does for a person: the actions sent to the daemon,
  the reviews before a change, and the readers that turn daemon answers and files into
  rows (projects, routes, policies, storage, kernels, the host report). The commands,
  the dashboard and the MCP server all use it. Put shared behaviour here.
- `internal/cli` is the command line: the command table, help, completion, flags, and
  each command's questions and output. `mcp.go` is the MCP server, which runs commands
  in-process.
- `internal/dashboard` is the terminal dashboard. It uses `internal/app` and
  `internal/term`, and never the other way round. Its
  [README](internal/dashboard/README.md) says how the screens, lists and questions
  behave.
- `internal/term` is the terminal layer: colours, the output standard's line forms,
  cleaning of outside text, tables, bars and raw input.
- The other packages under `internal` have one job each (policy, router, daemon,
  helper, image building). The top comment of each package says what it does.
- File names follow the command or the thing they handle, with an underscore between
  words: `project_check.go`, `vm_actions.go`.
- `images/NAME/` holds everything of one image: `spec.json`, `policy.json`,
  `workload.json` and `tree/`. `images/mkosi`, `images/kernel` and `images/gpu` are the
  parts all images share. `examples/` holds only examples. `packaging/` holds the
  installer, the services and the package scripts. `tools/release/` makes a release and
  `tools/check/` checks a real host.
- `docs/index.json` lists every guide in the groups of the dashboard screens. Add a new
  page there. `go test ./docs -update` remakes the tables in docs/README.md from it.
- The key tables in `docs/dashboard.md` come from the dashboard help, and the
  website's dashboard demo (`internal/dashboard/testdata/demo-frames.json`) from the
  dashboard itself, drawn for a sample host. After a change to what the dashboard shows,
  `go test ./internal/dashboard -update` remakes both.
- `internal/cli/testdata/json` has an example of each JSON reply that Scuro Desktop reads. After a
  new field, `go test ./internal/cli -run TestJSONExamples -update` remakes them. It refuses to remove a field.

## Add or change a command

1. Add or change the entry in `internal/cli/command_table.go`. The table makes
   `scuro help`, every `-h` screen, the usage that a wrong command prints and shell
   completion.
2. Add or change the handler in the `dispatch` switch in `internal/cli/main.go`.
3. Add the command to the table in `docs/cli.md`. A test fails when a command is
   missing from it.
4. Change the guide that describes the task. Write output to the
   [output standard](docs/cli.md#output-standard).
5. A change to commands, guides or the dashboard also changes the website. Rebuild its
   documentation bundle in the Scuro.io repository with `tools/build-docs.py`.

## Tests

Put a unit test next to the code it tests, in the test file of the same source file:
the tests of `routes.go` are in `routes_test.go`. Give a test a name that says what it
checks, not the review or the change that added it. Tests that need root, a loop device
or a real host skip themselves unless an environment variable named in the test turns
them on.

Go keeps the result of a test and runs it again only when a file the test itself reads
changes. A test that runs a script in a shell reads the script first, so that a change to
the script, or a move, runs the test again (see `packaging/scripts_test.go`). A test must
give the same result for every account: the dashboard demo, for example, never asks which
user runs it.

A change to what Scuro does on a real host is also checked on hardware before it is
merged. On a test host, `sh tools/check/hardware-check.sh` installs from the checkout and
checks a Debian VM from start to removal, and `sh tools/check/project-check.sh` checks the
project commands. [tools/release/README.md](tools/release/README.md#before-a-release-candidate) lists
the options and the GPU check.

## Writing rules

- Write documentation, the changelog, release notes, website text, pull request
  descriptions, commit texts and code comments in clear, direct language. The reader is a
  Linux user who is new to Scuro. Connect the sentences, so that the reasoning is clear.
- For each change, say what happened before, what happens now and why it matters to the
  user. For example: "VMs shut down up to 2 seconds faster. Before, Scuro always waited
  2 seconds at a shutdown, even if all processes in the VM had already exited."
- Use the usual Linux terms, such as root, directory, reboot, UID and journal. For the
  parts of Scuro, use the terms in the [glossary](docs/glossary.md), and always the same
  one for the same thing. Write commands, options and dashboard labels exactly as Scuro
  prints them.
- Command output and dashboard text follow the
  [output standard](docs/cli.md#output-standard), which is based on Simplified Technical
  English. Do not use that standard for any other text.
- Dashboard labels, key actions and help use Title Case. Full sentences use sentence case.
- Examples use placeholders such as `NAME`, `VM` and `FILE`, or the default names of
  Scuro, such as `debian`.
- A commit subject is one sentence in sentence case that says what changes. The body
  says how it was before and why it changes.

## Releases

The release steps, the key setup and the checks a release candidate must pass are in
[tools/release/README.md](tools/release/README.md).

## Contributor License Agreement (CLA)

By submitting a pull request, patch, or other contribution to this repository, you agree to the following terms:

1. **Original Work \& Authority.** You represent that your contribution is your original creation and that you have the legal right to submit it under these terms.
2. **Open-Source License.** You license your contribution under the same open-source license that governs this repository (Apache License, Version 2.0).
3. **Commercial \& Relicensing Grant.** You grant **@frizzoot** (and any future legal entity managing the Scuro Project) a perpetual, worldwide, non-exclusive, irrevocable, royalty-free license to use, reproduce, modify, distribute, sublicense, and incorporate your contribution into both open-source releases and separate commercial editions or hosted services.
4. **No Trademark Rights.** Submitting a contribution does not grant you any rights to use the **Scuro™** name, logo, or trademarks.

If you do not agree to these terms, please do not submit a pull request.
