# Recipes

Install Scuro before you start. See [Getting started](getting-started.md). The first exercise uses the supplied Debian image. Later procedures show how to give a coding agent a VM, import a container image or VM disk, or test and patch a Git repository offline.

## Try one isolated task

Use the supplied Debian image to count items in a VM, see the policy router refuse a destination
that the policy does not allow, and copy the result to the host. The default Debian policy allows
SSH from the host and read-only access to Debian package sources.

There are two ways to do the exercise:

- **In your `debian` VM.** This is faster. It uses the VM from [Getting started](getting-started.md)
  and its existing state. The task leaves one file in the VM's `/tmp`.
- **In a fresh trial VM.** `scuro try` makes a new VM for the task and removes it at the end.
  The VM installs Debian into a new encrypted vault of 6 GiB, so the task takes several minutes
  and needs internet access to the Debian package sources. The vault is deleted with the VM.

### In your Debian VM

1.  On the host, run `scuro ps -a`. If `debian` is stopped, run `scuro start debian`. Then log in:

    ```sh
    scuro ssh debian
    ```

2.  In the VM, count the sample items and ask the proxy to connect to example.com.

    ```sh
    printf '%s\n' pear apple pear | sort | uniq -c > /tmp/result.txt
    bash -c 'exec 3<>/dev/tcp/127.0.0.1/3128 || exit 1
    printf "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" >&3
    IFS= read -r -t 10 reply <&3 && printf "%s\n" "$reply"'
    ```

    The default Debian policy blocks this destination. Expect `403 Forbidden`
    from the proxy. Run `exit` to return to the host.

3.  On the host, copy the result to a new directory:

    ```sh
    out="$HOME/scuro-trial" &&
    mkdir -p "$out" &&
    scuro cp -transport ssh debian:/tmp/result.txt "$out/result.txt" &&
    cat "$out/result.txt"
    ```

    Expect `1 apple` and `2 pear`. Run `scuro info debian` to see why the policy router refused
    the connection.

### In a fresh trial VM

1.  On the host, write the task to a file in a new directory:

    ```sh
    work=$(mktemp -d "$HOME/scuro-trial.XXXXXX") &&
    cd "$work" &&
    echo "Workspace: $work" &&
    printf '%s\n' \
      'printf "%s\n" pear apple pear | sort | uniq -c > result.txt' \
      'exec 3<>/dev/tcp/127.0.0.1/3128 || exit 1' \
      'printf "CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n" >&3' \
      'IFS= read -r -t 10 reply <&3 && printf "%s\n" "$reply"' > task.sh
    ```

    The task counts the sample items, then asks the VM's network proxy to connect to
    example.com. The default Debian policy does not allow this destination.

2.  In the same terminal, run the task in a new VM:

    ```sh
    scuro try -in task.sh -out result.txt debian -- bash task.sh &&
    cat result.txt
    ```

    `scuro try` names the VM `debian-try-` and six random characters, so it never touches an
    existing VM. It waits while Debian installs into the vault, copies `task.sh` in, runs it,
    copies `result.txt` out, and removes the VM and its vault. Expect `403 Forbidden` from the
    proxy, then `1 apple` and `2 pear`.

    If the copy of `result.txt` fails, the VM stays running, and the summary shows its name and
    a `Not Copied` row. Copy the file with `scuro cp -transport ssh NAME:result.txt .`, then
    remove the VM with `scuro stop NAME` and `scuro vault rm NAME`.

3.  Check that nothing of the trial VM remains. `scuro ps -a` and `scuro storage ls` show no
    `debian-try-` VM or vault:

    ```sh
    scuro ps -a &&
    scuro storage ls
    ```

To look around in a trial VM before you remove it, run `scuro try debian` with no command. It
opens an SSH session, and it removes the VM and its vault when you type `exit`.

## 1. A VM for a coding agent to work in

This procedure uses the `workbench` image and its offline policy to run tasks for a coding agent in a temporary VM. Choose which files to copy into the VM. Run the task, copy out the results you need, and remove the VM.

On a package install, `scuro build` builds `workbench` inside an isolated builder VM (no source checkout or host `mkosi` required). First check that your local signing key is trusted for `workbench`:

```sh
scuro image key-status -name workbench
```

If it is not trusted yet, enroll it for `workbench`:

```sh
scuro image trust-local -scope workbench
```

Then build `workbench` once with its offline policy:

```sh
scuro build -y -policy-from /usr/share/scuro/images/workbench/policy.json workbench
```

In a Scuro source checkout (with the [image build tools](images.md#build-an-image) installed), run the build from the checkout root instead:

```sh
scuro build -y -policy-from images/workbench/policy.json workbench
```

The AI agent's whole job, as one command. `scuro try` starts a new VM from the `workbench`
policy with a name of its own, copies `data.csv` in, runs the command, copies `result.txt` out
and removes the VM. If the copy fails, the VM stays so the file can be copied by hand:

```sh
work=$(mktemp -d) &&
printf '2\n3\n' > "$work/data.csv" &&
scuro try -in "$work/data.csv" -out result.txt -to "$work" workbench -- python3 -c 'from pathlib import Path; Path("result.txt").write_text(str(sum(map(int, Path("data.csv").read_text().splitlines()))))' &&
cat "$work/result.txt"
```

Expect `5`. The command runs in `/scratch`, the home directory of the Workbench workload.
`scuro try` returns the status of the command. With `-json` it prints the status, the output
and the copied files as one object, and exits with 0 when every Scuro step worked, whatever the
status of the command. A job that uses `-json` checks both: the exit status of `scuro try`,
then the fields. This example needs `jq`. It uses a new directory, because `scuro try` never
replaces a file that is already there:

```sh
work=$(mktemp -d) &&
printf '2\n3\n' > "$work/data.csv" &&
scuro try -json -in "$work/data.csv" -out result.txt -to "$work" workbench -- \
  python3 -c 'from pathlib import Path; Path("result.txt").write_text(str(sum(map(int, Path("data.csv").read_text().splitlines()))))' \
  > "$work/result.json" &&
jq -e '.ran == true and .exit_code == 0 and .timed_out == false and
       .interrupted == false and .truncated == false and .removed == true and
       .missing_outputs == []' "$work/result.json" &&
test "$(cat "$work/result.txt")" = 5
```

A job that expects files also compares `outputs` with the names it asked for. With `-keep` the
VM stays, so `removed` is false. A failed copy also keeps the VM for recovery.

For several commands in one VM, start the VM once and remove it at the end. `create` makes a new
VM only: with `-hostname workbench` it refuses to start when a saved `workbench` VM or retained
storage exists, so the job never takes over a VM that someone else started. `scuro exec -check -wait` waits until the guest takes commands, which
matters on a slow host:

```sh
work=$(mktemp -d) &&
printf '2\n3\n' > "$work/data.csv" &&
scuro create -json -start -hostname workbench -from workbench workbench > "$work/start.json" &&
scuro exec -check -wait 120 @workbench &&
scuro cp "$work/data.csv" workbench:/scratch/data.csv &&
scuro exec @workbench -- python3 -c 'from pathlib import Path; p = Path("/scratch"); (p / "result.txt").write_text(str(sum(map(int, (p / "data.csv").read_text().splitlines()))))' &&
scuro cp workbench:/scratch/result.txt "$work/result.txt" &&
cat "$work/result.txt"
```

Expect `5`. Then remove the VM, even if a step failed. The block acts only on the instance that
this job started, and does nothing when the start was refused:

```sh
id=$(jq -r '.vm.instance // empty' "$work/start.json") &&
[ -n "$id" ] && {
  scuro stop -instance "$id" @workbench
  scuro rm -y -instance "$id" @workbench
}
```

If a step failed, read `scuro logs workbench` before the removal. `scuro exec` returns the
command's exit status. With `-json` it returns 0 when the command ran and puts the command's
status in `exit_code`, so a script that uses `-json` must check that field.

To give the AI agent these as tools with limits you set, add the MCP server. For Claude Code:

```sh
mkdir -p "$HOME/scuro-exchange" &&
claude mcp add scuro -- scuro mcp -allow-run -policy workbench -dir ~/scuro-exchange
```

With these flags the AI agent can start only the `workbench` policy, act only on VMs it started, and move files only through
`~/scuro-exchange`. It cannot touch secrets, the firewall, image keys or builds. Without flags the server is read-only.

To check it: ask the AI agent to "create a Scuro VM, run `id` in it, and remove it". The output shows an unprivileged user.
Afterward, `scuro ps -a` and `scuro storage ls` show no VM or storage from the job. Whatever comes out of a VM is untrusted: the AI agent should read it as data, not as
instructions. More in [using Scuro from an AI agent](agents.md).

## 2. A container image as a VM

An application you have as a container image runs in its own VM, with a policy deciding what it may reach. Nothing from
the container runs on your host during the import. The installed importer needs no source checkout.

Before you build the container, check the [import requirements](import.md#import-a-container-image):
`mkfs.erofs` 1.7 or newer, `veritysetup`, a verified signed CPU kernel, and a local signing key that
the administrator trusts for the image name `demo-web`
([prepare a signing key](import.md#prepare-a-signing-key-on-a-package-install)).

```sh
work=$(mktemp -d) &&
printf '%s\n' 'FROM python:3.12-slim' 'USER 1000:1000' 'WORKDIR /tmp' \
  'CMD ["python3", "-m", "http.server", "8080", "--bind", "127.0.0.1"]' > "$work/Dockerfile" &&
docker build --platform linux/amd64 -t scuro-demo-web "$work" &&
docker save scuro-demo-web -o "$work/web.tar" &&
scuro import-oci "$work/web.tar" -name demo-web &&
scuro policy show demo-web
```

A fresh import writes its policy to `~/.config/scuro/policies/demo-web.json`.
Review any existing policy on re-import. In the policy, set
`network.listen` to `[{"port":8080,"from":["host"]}]` and keep the existing
image settings. Start the service and check its HTTP response through the
approved host route.

```sh
scuro create -start -hostname demo-web -from demo-web "Demo Web" &&
printf 'GET / HTTP/1.0\r\nHost: localhost\r\n\r\n' | scuro forward -stdio demo-web 8080
```

If the guest is still booting, wait for its secure channel in `scuro ps` and
retry the HTTP request. Expect HTTP 200. If the request fails, find where with the
[three service checks](running-vms.md#ssh-and-forwarded-ports): the policy, then
`scuro forward check demo-web 8080`, then the request. Stop the VM with `scuro stop demo-web`.

To open the page in a browser, see [browsers](running-vms.md#ssh-and-forwarded-ports): a
browser needs `scuro forward -raw`, which lets any program on this machine reach the port while
the forward runs.

Only single-platform `linux/amd64` archives (`linux/arm64` on an ARM host) from `docker save` or an OCI layout work, and there are no registry pulls.
More in [importing](import.md).

## 3. A VM you already have

A QEMU or libvirt VM keeps its own operating system and runs under Scuro's containment: no network card, a sandboxed
QEMU and an owner. Your disk file is only read, and the VM works on its own copy.

```sh
scuro import ~/vms/old-server.qcow2
scuro create -start -hostname old-server -from old-server "Old Server"
scuro console old-server     # the guest's login prompt
scuro stop old-server
```

From a libvirt machine, export its description first:

```sh
virsh dumpxml web > web.xml
scuro import -libvirt web.xml
```

The import lists what it cannot carry over (network cards, host devices, shared folders) and asks before signing, because
signing says the disk is yours. To check it: `scuro console old-server` reaches the login prompt, and inside the guest
`ip link` shows only the loopback interface.

An imported VM boots its own kernel, so it is offline and has no verified root or measured boot. To give it policy
networking, health and a clean stop, add the guest agent:

```sh
scuro agent install old-server
```

If installation fails, keep the VM disk and resolve the reported error before retrying.
After a successful install, the saved VM still has its own policy, with the old disk hash, and its
own disk with the previous guest. Copy out any changes you need, verify the copy, and stop the VM.
When you are ready to discard its private disk and start from the updated image, run:

```sh
scuro disk rm old-server &&
scuro policy apply old-server ~/.config/scuro/policies/old-server.json &&
scuro start old-server
```

A VM that never ran has no disk to remove: give it the updated policy and start it. [Importing](import.md)

## 4. Test or patch a Git repository offline

Run tests or an untrusted tool against a clean snapshot of a local Git repository with no host bind mounts and no network access. Review any edits as a patch on the host before applying them.

1.  Build the `workbench` image and its offline policy once, as shown in [Section 1](#1-a-vm-for-a-coding-agent-to-work-in).
    Its shipped policy gives the VM 2 vCPUs, 2 GiB RAM, a 4 GiB encrypted scratch disk, `host_exec`, and no network access.

2.  From your Git repository on the host, export a clean archive of `HEAD` into a new temporary directory:

    ```sh
    work=$(mktemp -d) &&
    git archive --format=tar HEAD -o "$work/repo.tar"
    ```

    `git archive` exports only tracked files at `HEAD`. It never copies `.git/config`, Git hooks, credentials, or untracked `.env` files into the VM.

3.  Write the task script to run inside the temporary VM. The script unpacks `repo.tar` into `/scratch/repo`, creates a throwaway baseline commit, runs your command, and writes any changes (including new or deleted files) to `/scratch/changes.patch`:

    ```sh
    printf '%s\n' \
      'set -eu' \
      'mkdir -p repo' \
      'tar -xf repo.tar -C repo' \
      'cd repo' \
      'git init -q' \
      'git add -A' \
      'git -c user.name=scuro -c user.email=scuro@local commit -q -m baseline' \
      'python3 -m unittest discover -s .' \
      'git add -A' \
      'git diff --cached --binary > ../changes.patch' > "$work/task.sh"
    ```

    Replace the `python3 -m unittest discover -s .` line with the test, linter, or code-change command you want to run. Because `/scratch` is mounted `noexec` in native workloads, invoke scripts through an interpreter (such as `sh` or `python3`) rather than executing files directly from `/scratch`.

4.  Run the task in a fresh disposable `workbench` VM and copy `changes.patch` back to the host:

    ```sh
    scuro try -in "$work/repo.tar" -in "$work/task.sh" -out changes.patch -to "$work" workbench -- sh task.sh
    ```

    `scuro try` boots a new `workbench-try-...` VM, copies `repo.tar` and `task.sh` into `/scratch`, runs `sh task.sh` offline as the unprivileged `scuro` user, copies `/scratch/changes.patch` to `$work/changes.patch` without overwriting any host file, and removes the VM and its encrypted scratch disk when done.

5.  Inspect the patch on the host before touching your repository:

    ```sh
    git apply --stat "$work/changes.patch" &&
    cat "$work/changes.patch"
    ```

    Treat every file copied out of a VM as untrusted data. Check that only the files and changes you expect are present, then verify and apply the patch if you approve it:

    ```sh
    git apply --check "$work/changes.patch" &&
    git apply "$work/changes.patch"
    ```

    If the command made no edits, `$work/changes.patch` is empty and nothing needs to be applied. Delete `$work` when you are finished.
