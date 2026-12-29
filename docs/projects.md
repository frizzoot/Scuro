# Projects

A project groups VMs and lists which of them may reach each other. It holds no images
and no policies of its own. Each VM keeps its own image and policy, and the router
enforces each VM's policy. The project is the plan: a check compares the plan with what
the policies allow.

Replace `NAME` with the project's name and `VM`, `FROM` and `TO` with VM names.

## Set up a project

Follow these steps in order. Each step checks the project again and warns when the
check does not pass.

1. Create an empty project. It needs nothing but a name.

   ```sh
   scuro project create NAME
   ```

2. Create the VMs in the project. Each new VM copies the `debian` policy and boots the
   `debian` image, unless you choose others with `-from POLICY` and `-image IMAGE`.

   ```sh
   scuro create -project NAME VM
   ```

   To add an existing VM, run `scuro project add NAME VM`.
   `scuro clone -project NAME` also makes a VM that joins.

3. Connect the VMs that must talk. This lets `FROM` reach `TO` on `PORT`.

   ```sh
   scuro project connect NAME FROM TO PORT
   ```

   Scuro changes both policies: a route in `FROM`'s policy and a listen rule in `TO`'s
   policy. A running VM gets the change at once. A stopped VM gets it at its next start.
   The project lists the route.

4. Start the VMs with `scuro start VM`.

In the [dashboard](dashboard.md#home), open **Home › Projects** and press
`n` to create a project. In the open project, press `n` for a new VM, `a` to add a saved
VM and `c` to connect two members. The **New VM** screen also has a **Project** row.

## How a project knows who talks to whom

The project file lists every allowed connection as a route: from one VM, to another VM,
on one port. It also lists the members that allow host commands (`scuro exec` and
`scuro cp`). `scuro project show NAME` lists the members and the routes.

`scuro project check NAME` reads each member's policy and compares it with the list.
It passes only when the policies allow exactly what the project lists.

| What the check finds | Result |
| --- | --- |
| A listed route that both policies allow | Pass |
| A listed route that the policies do not open | Fail |
| A route that the policies open and the project does not list | Fail |
| A route that only one policy allows | Fail. It never works, listed or not |
| Host commands that differ from the list | Fail |
| A member whose policy cannot be read | Incomplete |

A route can lead outside the project, to another VM on this host or to a VM on a
[paired host](peers.md). The project lists it like any other route. Only the member's
side is checked, because the other policy is not part of the project.

```text
CHECK      FROM  TO   PORT  LISTED  FOUND    RESULT
Route      api   db   5432  Yes     Agreed   Pass
Route      web   api  8080  Yes     Agreed   Pass
Route      web   db   5432  No      Agreed   Fail
Host Exec  host  api  -     No      Off      Pass
Host Exec  host  db   -     No      Off      Pass
Host Exec  host  web  -     No      Off      Pass

Error: 1 of 6 rules failed in NAME
    The project does not list the route from web to db on port 5432
    Hint: Preview the update to the project: scuro project accept -dry-run NAME
```

If the change was a mistake, correct the policy, or run
`scuro project disconnect NAME web db 5432` to take the route out of both policies.
If you meant it, accept it as below.

## Accept a change made outside the project

`scuro policy apply` and edits to policy files change access without the project. Scuro
checks the projects of a VM after `scuro policy apply` and warns when one fails.
`project accept` updates the project record for all members. It leaves the VM policies unchanged.
Review every change, including any unrelated routes or host command permissions. If you intended to
revoke access, change the policy first. Preview the update with the following command.

```sh
scuro project accept -dry-run NAME
```

The preview lists each route the project will add or remove, and each member whose
host commands change. Check every line. If a change is unexpected, correct the policy
and check again. When every change is one you meant, save it:

```sh
scuro project accept NAME
```

Accept adds the routes the policies open and removes the ones they no longer open. It
also records which members allow host commands. It never lists a route that only one
policy allows: fix that with `project connect` or `project disconnect`. Accept stops
when a member's policy cannot be read.

## Change membership

| Goal | Command |
| --- | --- |
| List the projects and their checks | `scuro project ls` |
| See the members and routes | `scuro project show NAME` |
| Add a saved VM | `scuro project add NAME VM` |
| Let one member reach another | `scuro project connect NAME FROM TO PORT` |
| Remove a route | `scuro project disconnect NAME FROM TO PORT` |
| Remove a member | `scuro project remove [-y] NAME VM` |
| Rename the project | `scuro project rename NAME NEW-NAME` |
| Delete the project | `scuro project delete [-y] NAME` |

Every command that changes a project, except `create` and `rename`, takes `-dry-run`. It shows
the change and saves nothing. For `connect` and `disconnect` it lists the rules that each
policy gets or loses, and whether they take effect now or at the next start of the VM.

`remove` changes no policy, so every connection the policies open stays open after it. When
any access stays (a route both policies allow, a route to a VM outside the project, host
commands), or a policy cannot be read, it lists that access and asks first; `-y` answers yes for
a script, and `-dry-run` lists it and changes nothing. A member with nothing open leaves without
a question. To close a route first, use `disconnect`. The removal goes ahead only when the
access read again after the question is the same as the access listed.

`connect` and `disconnect` read and check both policies and the new project file before
they change any of them, and change nothing when a policy cannot be read, the daemon
refuses one of the changes, or the project would be too large. A policy file that another program changes during the command is kept
as it is, and the error says which policy was already changed. `disconnect` also takes a listed route to or
from a paired host (`web model-server.lab 8080`, `lab/client web 22`): only the member's
policy changes. Host access (`from: ["host"]`) is not a project route; change it in the
VM's policy.

Adding a VM lists the routes its policy opens and its host commands. Nothing is copied:
each check reads the VM's policy as Scuro has it saved. Removing a member changes no
policy and keeps the routes that another member still opens. A VM can be in several
projects.

Projects list VMs by hostname. `scuro rename` changes only a VM's label, so the project and
its routes stay as they are. `scuro rm` removes the VM from its projects and checks them
afterwards.

`project add` takes a VM by its hostname, its exact label or `@HOSTNAME`, as every VM command
does. `remove`, `connect` and `disconnect` look among the project's members, so
`scuro project connect app "Fast Cache" @db 5432` names the member labelled Fast Cache. A name
that is one member's label and another's hostname changes nothing, and the error lists both
hostnames. `disconnect` also takes an end outside the project: `NAME.PEER` or `PEER/NAME` on a
paired host, or a VM of this host, even one that was removed or that this account cannot see.
Only the member's policy changes. The other endpoint stays as it is. Projects that contain only
policy files have no labels and need no daemon.

### Review a change from a script

With `-json`, these commands print the change as one object. `-dry-run -json` also gives a
`base` value. Pass it back with `-base` to make only the change that was reviewed:

```sh
scuro project connect -dry-run -json NAME web db 5432
scuro project connect -base BASE -json NAME web db 5432
```

Scuro finds the change again with the project locked. If the project file, a policy that the
change starts from, or the change itself is different, it refuses with exit status 1 and changes
nothing. `remove` and `delete` still need `-y` with `-base`, since a script cannot answer the
question. [The fields](cli.md#using-scuro-in-scripts)

## Delete a project

`scuro project delete NAME` deletes a personal project. Before it asks, it shows what goes and
what stays:

```text
Deletion of the project NAME
    Deleted        The project file ~/.config/scuro/projects/NAME/scuro.json
    Folder         ~/.config/scuro/projects/NAME. Kept, with 1 other file: notes.txt
    Kept           The VMs api, db, web, with their saved policies, vaults and disks
    Access         Unchanged. Deleting a project changes no policy
    Still Allowed  web to api on port 8080
```

Only the project file goes, and the folder when nothing else is in it. Any other file in the
folder stays, policy files included: they are files, not the saved policies of VMs. A project
grants nothing: each VM's own saved policy is what the router enforces. So every member VM
stays, with its policy, vault and disk, and every route and host command that the policies
allow stays allowed. To close a route, disconnect it before the project is deleted. A project
file that cannot be read can also be deleted. Its members appear as unknown. VMs stay unchanged either way. A later `project create` with the
same name uses the folder again, with the files that stayed.

`-dry-run` shows the review and deletes nothing, `-y` deletes without the question, and
`-json` (with `-dry-run` or `-y`) gives the review as JSON. The top-level `folder` holds
the path. `deleted.file` names the project file and `deleted.folder` is a boolean.
Other fields include `kept_files`, `more_files`, `policy_files`, `kept_vms`,
`still_allowed`, `host_exec`, `problem` and `unknown`, and with `-dry-run` the `base`. The deletion goes ahead only when the
review read again after the question is the same, the project file byte for byte included.
Only a personal project with a project file can be deleted. To stop using another folder as a
project, delete its `scuro.json` file: its policy files stay.

## The project file

Each project is a folder under `~/.config/scuro/projects/` that holds one file,
`scuro.json`.

```json
{
  "version": 1,
  "members": [
    {"name": "api"},
    {"name": "db"},
    {"name": "web"}
  ],
  "routes": [
    {"from": "api", "to": "db", "port": 5432},
    {"from": "backup", "to": "db", "port": 5432},
    {"from": "web", "to": "api", "port": 8080}
  ],
  "host_exec": []
}
```

| Field | Meaning |
| --- | --- |
| `members` | Up to 64 members. A member with only a `name` is the saved VM of that name on this host. A member with a `file` is a policy file in the project folder (see below) |
| `routes` | Every route the members' policies open, including routes to VMs outside the project (`backup` above). An end on a paired host is `NAME.PEER` for a route out and `PEER/NAME` for a caller |
| `host_exec` | The members whose policies allow host commands |

Scuro writes this file for you. The project grants nothing: removing it changes no VM.

## A project in a folder of policy files

Policy files kept in a repository can be a project too. Run this once in the folder,
when the policies give the access you want. First preview the project:

```sh
scuro project init -dry-run
```

Check the members and the routes in the preview. When they are what you want, save
the project:

```sh
scuro project init
```

Scuro uses the `policies` subfolder if there is one, or the JSON files in the folder.
List files to choose some. It saves `scuro.json` there, with each file as a member and
the routes the policies open. A route that only one policy allows is not listed, and
`init` warns about it. Keep `scuro.json` with the policies in version control, and run
`scuro project check` after a change. Other commands take the folder path in place of
`NAME`, such as `scuro project check path/to/folder`. Use `./NAME` for a folder in the
current directory, so that it is not read as a project name.

## Use the result in a script

`scuro project check -json NAME` gives `project` with `status`, `members` (each with
`kind` `vm` or `file`, and `problem` when its policy cannot be read) and `checks`. Both
lists are `[]` when they are empty. An `Incomplete` status has a `reason`: `no_members`
for a project with no members, `policy_unreadable`, or `policies_changing` when the VM
policies changed while they were read, each time it read them (a check is made only from
policies read in one state). Each
check has `check` (`route` or `host_exec`), `from`, `to`, `port`, `listed`, `found` and
`result`. The exit status is 0 for `Pass`, 1 for `Fail` and 2 for `Incomplete` or
invalid input. A failed rule gives `Fail` even when another rule cannot be checked.

Do not run `project accept` in CI: review a change to `scuro.json` together with the
policy changes.

## Move or back up a project

Copy `~/.config/scuro/projects/NAME/` to the same place on the other host. The VMs,
images, vaults and secrets stay on the host where they are. Move them separately, see
[vault backup](storage.md#back-up-a-vault). Keep backups outside the folders that
`scuro uninstall -purge` removes.
