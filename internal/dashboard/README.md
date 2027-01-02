# How the dashboard behaves

This page is for contributors. It describes the dashboard's behaviour in full:
refresh, stale answers, paste, wide characters, terminal support and every
screen in detail. The user guide is [docs/dashboard.md](../../docs/dashboard.md).
Keep both true when the dashboard changes.


The terminal dashboard gives you a live view of your Scuro host and its VMs. You can manage policies, network access, images, vaults, and GPUs from the same interface. Check which protections Scuro has verified, see why the policy router denied a connection, or review a policy change before you apply it.

Run `scuro dashboard` in a terminal on the host. To inspect the host without changing settings or VM state, run `scuro dashboard -read-only`. For remote access, replace `HOST` with the host’s SSH name or address:

```sh
ssh -t HOST scuro dashboard
```

The `-t` option allocates the terminal the dashboard needs.

Press a number key to open a screen. The screens are Home (`1`), Machines (`2`), Network (`3`), Assets (`4`), Access (`5`), Host (`6`), and Settings (`7`). Press `!` to open **Host › Controls**. Press Tab or Shift-Tab to change screens. Press Left, Right, `[`, or `]` to select a section. Press `?` to see the shortcuts for the current screen.

## Using the mouse

Mouse input is on by default in terminals that support mouse reporting, including over SSH
when your terminal forwards it. Use the left button to click and the wheel to move or scroll.

- Click a screen tab or section name to open it. Use the wheel to move the selection in a list
  or scroll a page.
- Click a row to select it. Click the selected row again to open it. The same pattern selects
  and opens a setting in the New VM form.
- Click an action in the bottom row to use its shortcut. You can click **New**, then
  **Create and Connect**, **Create and Start** or **Save Stopped** under the form. When a question is open, use the options in the bottom row to
  confirm or cancel. Text fields and typed confirmations still use the keyboard.

Most terminals let you hold Shift to select terminal text while mouse reporting is on. To use
only the keyboard, set **Settings › Mouse** to **Off**.

## Pasting

In terminals that mark pasted text (bracketed paste, which most do), a paste is text, never
keys. In a text field it goes in as one line, without the line break that often ends a copied
line, and Enter is still pressed apart, so a paste never submits a field. Text of more than one
line is refused there with `Paste one line only`. Pasted into a list or a question, nothing
happens, and a typed confirmation must be typed. A terminal without bracketed paste sends the
text as if it were typed. The dashboard turns the mode on while it owns the terminal and off when
it hands the terminal over or quits. Characters that take two cells (Chinese, Japanese, Korean,
most emoji) and marks that combine with the one before are measured by the cells they take, so
rows fit the window and the cursor stands after the text.

## Screens and sections

| Key | Screen | Sections |
| --- | --- | --- |
| `1` | Home | Inventory (one row per kind of resource), Projects, Attention, Activity (what this dashboard did and saw this session) |
| `2` | Machines | the VM list, showing Active, All or Stopped |
| `3` | Network | Routes, Host Access, Forwards, Peers, Interfaces, Network Activity |
| `4` | Assets | Images, Kernels, Vaults, Disks |
| `5` | Access | VM Rules, Policy Files, Secrets, VM Protections |
| `6` | Host | Overview, GPUs, Drives, Doctor, and Controls. Press `!` to open Controls. |
| `7` | Settings | Dashboard preferences |

The **Machines** screen has one list with three filters (`Show ● Active ○ All ○ Stopped`).
Active shows running and paused VMs. Each VM keeps its own state (Running or Paused) in the list.
Press Left or Right to change the filter. In a narrow window, the tab row shows only the shortcut for each other screen.

The header is always three rows, so nothing moves when you change screen. The first has the title
and, at the right edge, the host, your user and when the VM list was last read. The second
numbers the screens. The third starts at the left edge on every screen: its sections, with a
count at the right edge, or, inside a page (a VM's details, one policy), where you are
(`Machines › web › Details`). The current screen and section are in square brackets, so they
show without color too.

## Colours

Standard colors, in a lighter and a darker shade. The lighter shade is for what should stand
out, the darker for the labels around it.

| Shade | Used for |
| --- | --- |
| Light green, yellow, red | good, to look at, and wrong: running, healthy, pending, failed. Red is also the color of anything that cannot be undone |
| Bottom line | plain for a note or an observed change, cyan while something runs, green only for a finished action, yellow for a result that needs a look (partial), red for an error |
| Light cyan, bold | keys in the bottom line, the current screen and section, where you are, and a question that is answered by typing |
| Light blue | table headings, panel titles, the names of rows of facts, owners |
| Bold white | the title and the names of VMs |
| Light magenta | GPUs |
| Cyan (standard) | Image names. The dashboard uses dim cyan for inactive screens and sections. |
| Dim | labels, rules, stopped VMs, values that do not apply |

A selected row has a leading gutter marker (`▎` or `>`). Under a bundled theme it uses a
tinted selection background that preserves each cell's semantic colors; in the Terminal
palette, 16-color output, and `NO_COLOR` mode it is drawn inverted. Everything that has a
color also has words: a state is never shown by color alone.

## Home screen

**Inventory** is the Home screen: the summary of
`scuro report`, with one row per kind of resource (projects, machines, routes, host access, forwards,
images, policies, secrets, vaults, disks, graphics cards), its count, a short
breakdown and its **Visibility**, whose data the row covers (`Own`, `Host`, `Mixed` or `Project`).
The **Projects** row comes first and is the dashboard's own: the projects you can open and their
members. Up and Down choose a row and Enter opens the screen and section that lists that kind. It is
read again every 10 seconds while shown, changes nothing and works in read-only mode. `r` reads it again
at once and verifies the kernels again. The header and the section row show the time of the report in
view, not of the Machines list. A line above the rows counts what Attention lists
(`Attention: 1 error, 2 warnings`). Under the rows, the selected row's whole detail shows when
the table cuts it, and why a row is not complete. In a narrow window, where the Visibility
column is left out, that line says what the row covers. The dashboard opens on Machines unless
Startup Screen says Home.

**Breakdown (`i`).** `i` splits the selected row's count into the groups its detail names
(Machines: Running, Paused, Stopped and, when other users' VMs are listed, Own; Routes: Allowed,
Waiting, Remote, Blocked, Unavailable; Images: Usable, Not Usable; Vaults: With a VM, Retained, Unreadable;
Disks: With a VM, Retained, Temporary; and so on), each with how many and the first names.
Choosing a group lists its resources with one fact each (an image's error or how many VMs use
it, a policy's directory and problems), and choosing one opens the section that lists it with that
resource selected. A group of one opens it at once. The groups are counted from the same report
and the same rules as the row. Each machine appears in one runtime group (Running, Paused or
Stopped); Own includes your machines across those groups, so it is a subtotal, not one more
group. The other rows' groups add up to the count (a guest kernel that needs attention is listed
apart, as the row does not count it). With a project selected, an image's note says how many of
its VMs are in the project and how many more use it elsewhere on the host. A row that was not
read completely says `N visible, total unknown`. The breakdown only reads.

**Project selection.** Press `p` on Inventory, Projects, Attention or Activity to show one
project or **All** (the default for each session; nothing is saved). The list holds your
personal projects and any project opened by its directory this session (Projects › `o`). Until the
project list has been read it says so and fills in when it arrives; it says when no project
exists or the list could not be read. The section row shows `Project: NAME`; in a narrow window
the row keeps only the section showing, so the project selection stays in view.
With a project selected, each row counts that project's own resources: its VM members (a policy
file with the same name as a VM never makes that VM a member, and a VM shared by two projects
counts once in each), the images they use, their vaults, disks and forwards, the routes and host
access that touch a member (a route to a VM outside the project is counted as **outside**), and
the project's policy files. Guest kernels, secrets and GPUs belong to the whole host: their rows
read `?` and **Host-wide only. Choose All**, never zero. Attention keeps the items of the
project's own resources (a route's when either end is a member) and every host-wide item (kernels, GPUs, builds, a part of the report that
could not be read), and adds the project's own: its check when the last one failed
(**Last check failed**) or none has been read yet (**Project check unavailable**, Unchecked; the
check is read while the project is selected), and each VM member that is not among the VMs this
account can see. Enter on one of those opens the project. A destination that is not filtered by
project says so (`Opens Machines › All, all of the host`). The selection never changes what an
action acts on: New VM, Clone, project
edits and Host › Controls keep their own targets. A project that is no longer listed stays
selected and says so; deleting the selected project here returns Home to All and says why.

**When a refresh fails**, Inventory and Attention keep the last report and say at once, above it:
`Refresh failed. Showing TIME. Press r to retry`. The older rows are dimmed.

**Back.** Enter on Inventory, the Projects row or Attention (or a choice in a breakdown) opens a
list and remembers where it came from. The section row then shows `From Inventory · Esc Back`, and Esc returns to the same
section and row, before it clears anything on the list. The screen the jump led to is put back
as it was too: its section (Active stays Active), the Machines filter and the selected VM. A
number, Tab, a change of section, or a click on a tab or section name forgets the way back.

**Projects** (Right from Inventory) lists the projects you can open and checks them. See
[Projects section](#projects-section). In an open project, `p` (Use Project) shows that project
on Home.

**Attention** lists only what needs a look, errors first: a running VM
whose health check fails or whose protections are not as intended, a guest kernel or image that
cannot be verified, an invalid policy file, a graphics card that is Quarantined or Dirty, a vault or
disk kept without a matching VM (**Retained**: it can hold data worth keeping, so the dashboard
never suggests removing it), a route whose rule names a VM this account cannot check
(**Unavailable**: the item names the VM whose policy still holds the rule, and Enter opens the
route on Network › Routes), builds that differ, and any part of the
inventory that could not be read. A line above the list counts them. Under the list, the selected item says what it affects
and where Enter goes: how many VMs use a failed image and which, a policy's first problem and how
many more, the VM a card was last held by, then `First seen TIME · Last checked TIME · Opens
Assets › Images`. Enter opens that section and selects the affected resource; if a key is pressed
before the list arrives, the selection stays where the user put it. On a failed image, `i`
(Affected VMs) lists the VMs that use it and opens one on Machines.

An item keeps its place and the time it was first seen this session across refreshes: it is
known by its resource and the kind of problem, not by its wording. An item is cleared only by a
check that ran and passed. When a read has no usable result for it, it is not cleared: it stays
as **Unchecked**, with the reason and the time of the last read that checked it, until a read
says otherwise. That happens when a part of the report cannot be read (the GPUs, the routes, or
some policy directories), when a running VM's health is not known yet (`Awaiting health result`), and when
builds could not be compared (`Comparison unavailable`). `f` (Show) chooses All, Errors, Warnings or Unchecked; the count line
then says how many of all are shown and how many errors the view leaves out. Attention uses the
same read as Inventory and says `Nothing needs attention` when the list is empty, and `No
matching findings` when only the view hides them. A project reads as clean
(`Nothing in this project needs attention. Project check passed TIME`) only when its last check
passed and every VM member is listed; a project with no members says so instead.

**Activity**, the last section of Home, is what this dashboard did and saw this session,
newest last, with its TIME, RESULT, TARGET and SUMMARY. Press `m` from any screen to open it,
and Esc to return. It keeps one entry for each:

- **Action** that finished here: Completed, Partial (done, with a part that needs a look),
  Failed, or Unknown. The outcome comes from the daemon's answer, not from how the message
  reads: a refusal, or a request that could not be sent at all, Failed; a request that was sent
  and got no answer is Unknown (`The reply was lost … Check Machines before trying again`), as
  it may have been carried out. Nothing is retried. Its target is the VM or project it acted on;
  a clone's target is the copy it made. Only an action on a VM names a VM: a secret that shares
  a VM's name is not that VM, and a secret's entry keeps no name (`Saved a secret`). Save and
  Start keeps each step (Save VM, Join Project, Write Policy File, Start VM) with Completed,
  Failed, Skipped or Unknown, so a VM that was saved while the project update failed reads as
  Partial, never as a plain failure, and a save whose answer was lost reads as Unknown.
- **Change** seen between two reads: a VM's state (`Running → Paused`), an Attention item that
  appeared (Observed) or passed its check (Cleared once, with what it said before), a report that
  failed (`Refresh failed`) or was read again (`Reading resumed`). Changes are compared on the
  lists as the daemon sends them, never on what a filter shows, and a VM missing from a read of
  running VMs is never taken as stopped. A change is attributed to no one: it may have been made
  elsewhere, its time is the time of the read that saw it, and a VM can change twice between
  two reads. A VM saved again under the same name is another VM, so no change is recorded
  between the two. An item whose resource went away or stopped is recorded as no longer checked
  (`No longer checked: Not running`), not as fixed.
- **Message** of the bottom line that is neither.

The same entry straight after itself is kept once, with `×N`. Up and Down select an entry
(End follows the newest again); the selection stays on its entry while new ones arrive, and
under the list, the selected entry's whole text and its steps show. Enter opens the entry:
result, target, time (and how many times since when), the projects its target belonged to then
and the one the action named, the summary, what a cleared item said before, and each step with
why it failed. A long entry scrolls (Up, Down, Page Up, Page Down) with its result kept in
view. An entry knows its VM by the VM's definition, not only its name: Enter opens it on
Machines only when the same VM is listed (a restart keeps it the same), and otherwise says why
a VM of the same name is not opened in its place. `f` (Show) chooses All, Problems (failed,
partial and unknown outcomes, and errors), Actions, Changes or Messages. With a project
selected (`p`), Activity shows the entries about that project's members, the actions that named
it (a Save and Start whose join failed included), and host-wide changes. A project renamed here
keeps its entries; one deleted here lets them go to All only. Entries are kept in memory for this session only, at most 100
(the section row then says `Last 100`), hold only the text the dashboard showed, and are never
written to disk or replayed.

### Projects section

On **Home** (`1`), select **Projects**. The list shows each project, the result of its
check, how many members and routes it has, and why a check does not pass. See
[Projects](../../docs/projects.md).

An open project shows, from top to bottom:

- **Check**, **Members**, **Routes** and **Directory**: the result, how many members run
  or are stopped, how many routes the project lists, and where its file is.
- **PROBLEMS**, only when the check does not pass: each rule that failed or could not be
  checked. Yellow means a policy cannot be read. Red means a rule failed.
- **MEMBERS**: each member, its type (VM or File), its state, whether host commands are
  on, and where its policy comes from.
- **ROUTES**: each route as FROM → TO, its port, whether the project lists it
  (**LISTED**), what the two policies give it (**POLICIES**: Agreed, Blocked, Unknown)
  and the **RESULT**.

Check and RESULT are green for Pass, red for Fail and yellow for Incomplete. The key
line shows only the keys that fit the project: `c` needs two members, and `A` shows when
accepting would fix a failed check.

| Key | Action |
| --- | --- |
| `n` | Create an empty project. Enter its name. The new project opens. |
| `o` | Open a project directory or its `scuro.json` by path. |
| Enter | Open the selected project: its check, its members and each route with its result. |
| `d` | Delete the selected personal project. The question lists what goes, the project file and the directory when nothing else is in it, and what stays: every VM with its saved policy, vault and disk, any other file in the directory, and the routes and host commands the policies still allow. Delete Project goes ahead only if all of that is still as listed. |
| `r` | Check again. |

In an open project:

| Key | Action |
| --- | --- |
| `p` | **Use Project**: show this project on Home. |
| `n` | New VM that joins the project: the New VM screen with **Project** set. |
| `a` | Add a running or stopped VM. The routes its policy opens are listed. |
| `c` | Connect two members: choose the caller, the member it may reach and the port. Both policies change. |
| `x` | Disconnect: choose a route of a member, listed or not, including one whose other end is outside the project, removed or on a paired host (only the member's policy changes then). Routes that fail come first. Scuro says which policies change and asks before it changes them. |
| `A` | **Review Project Changes**: update the project to match the policies, after a change made outside the project. The changes are shown first: PgUp and PgDn scroll a long list, and Accept waits until every line was on the screen. Home and End do not count the lines they jump over, and Enter on Accept moves to the first line not seen yet. Accept changes the project only, never a policy. |
| `d` | **Remove Member**. Its VM and policy stay as they are, so the question lists the connections that stay allowed, by both policies or on the member's side only, and anything that cannot be checked. **Review Connections** opens the member's routes to disconnect first. Remove Membership goes ahead only if the project and policies are still as listed. |
| `R` | Rename a personal project. A directory of policy files keeps its directory's name. |
| `D` | Delete a personal project, with the same question as `d` on the list. A directory of policy files is never deleted. |
| Esc | Return to the list. |

A VM can be in several projects. Its **Overview** lists them. Read-only mode permits
checks and disables edits.

## Machines screen

| Key | Does |
| --- | --- |
| Up/Down, j/k, PgUp/PgDn | choose a VM |
| Enter | Show details for the selected VM. You can also press `i`. |
| `a` | Show available actions for the VM. The groups are Inspect, Connect, Lifecycle, Configure, and Delete. Each action shows its shortcut. |
| Left/Right, `[` `]` | show Active (running and paused), All or Stopped VMs |
| `s` | Confirm a shutdown request. Scuro may power off the VM if shutdown fails. |
| `S` | **Force Stop**. Stops the VM at once, without a clean shutdown, after confirmation. |
| `l` | console log of the selected VM, running or stopped (below) |
| `f` | your background forwards (Network screen) |
| `r` | Confirm a restart. Save your work first. Restarting discards scratch data. |
| `p` | pause a running VM, resume a paused one |
| `b` | start a saved, stopped VM |
| `d` | **Remove**. Shows what goes and what stays (as `scuro rm -dry-run`), then asks: Cancel, Save Policy when a vault or disk stays, or Remove. |
| `i` | details of the selected VM (see below) |
| `/` | filter the list by name, image, state or owner (any case). An empty text or Esc clears it |
| `m` | Activity: what this dashboard did and saw this session (see Home screen) |
| `c` | Clone the selected VM with a new label. Scuro makes the copy's hostname from the label and shows it when the copy is saved. When there are projects, choose **No Project** or the project the clone joins. Memberships are never inherited. The clone gets the same image and policy, with new, empty storage: installed packages and files in the vault are not copied. The source VM keeps its data. |
| `n` | New: the New VM screen, or a new policy file on Access (below) |
| `R` | Edit Label: change the label of a saved VM, in any state. The hostname, address, storage and projects stay as they are |
| `P` | **Apply Policy File**: choose a policy file, review what it changes, then apply it to the VM (see [Apply a policy file to a VM](#apply-a-policy-file-to-a-vm)). Also on the details screen |
| `t` | attest a running VM with measured boot: checks its TPM quote and that it booted the installed image. Not available in read-only mode |
| `v` | **VM Rules**: what the VM can do now, in Access › VM Rules. Also on the Reach details |
| `Tab`, `Shift-Tab`, `1` to `7` | switch screens (Home, Machines, Network, Assets, Access, Host, Settings) |
| `!` | Host › Controls (block networking, pause VMs) |
| `?` | help |
| `q`, Ctrl-C | quit (VMs keep running) |

The header shows the host's processor use and the memory still free next to the VM
count when the window has room. Under the list, the selected VM also gets a
**Resources** row: the vCPUs and memory it was given, the memory its process really
holds on the host, and the processor time it takes (percent of one core). These are read
from the VM's process on the host (see the Host screen), so they work for every
VM, also an imported one without the Scuro agent.

## Console log (`l`)

Shows the end of the selected VM's console, the same text as `scuro logs`, and keeps it up
to date while the VM runs. It works for a stopped VM too, so the output of a VM that ended
within seconds can still be read. Up/Down and PgUp/PgDn scroll back (Home goes to the start
of what is kept), End returns to the latest, and Esc closes it. A VM started from the
Access or Assets screen opens its log at once.

## Details (Enter or `i`)

The details of the selected VM have five sections, shown in the third header row
next to the VM's name: **Overview**, **Reach**, **Security**, **Resources** and
**Logs**. Left and Right (or `[` and `]`) move between them and continue from the opposite end.
Up and Down go to the previous or next VM and stay on the same section, so two
VMs can be compared. A section longer than the window scrolls with PgUp, PgDn,
Home and End, and says which lines show. A question from here (`s`, `c`, `a` ...)
comes back to the same section. Enter, `i` or Esc go back to the list.

### Overview

The four panels (side by side on terminals of 100 columns or more, stacked below
that):

* **STATUS**: state, health, uptime, CPU, memory and disk use, image, owner, ids.
* **SECURITY**: what is true now (secure channel, measured boot, scratch
  encryption, end-to-end, inspection) next to what the policy asked for, with
  anything unusual in yellow. It also shows image tier, rollback protection, vault
  sealing, VRAM Wipe, and the first digits of the policy's hash (`scuro attest NAME`
  prints all of it). `off` means the policy opted out of that protection.
* **RESOURCES**: vCPUs, memory, scratch and vault size, GPU devices, volumes, and
  what the VM's process takes on the host now (Host Use).
* **NETWORK**: egress rules (read-only ones marked), routes to other VMs, ports
  it serves, credential-swap rules (secret *names* and destinations, never
  values), host-reachable ports, background forwards, rate limits. For a running
  VM it also shows the **byte budget** (used of limit per direction, yellow near the
  limit, red when used up, and when the counters start over) and the **last
  refusals** (time, destination, reason), newest first.

The refusals are the policy router's short memory of the last 20 per VM: nothing is stored,
and a daemon restart drops them. They help you see what an AI agent tried and why it
was refused. They are not a record. The daemon log is the record. Counters also
start over when the daemon restarts ([policy](../../docs/policy.md#speed-and-data-limits)).

The policy part is one daemon request (`info`) that, like `logs`, only the VM's
owner or root may make. A stopped VM shows its saved policy.

### Reach

What the VM may reach and who may reach it, unfolded:

* **ACCESS**: a summary, one row for each kind of access (access_summary.go):
  Outbound, Incoming (this host's ports and VM routes), Host Exec, Storage (and what a
  stop clears), Credentials (names, and where the router sends them), On Restart (the
  saved changes, or On Start for a VM that is not running) and Unknown (what is not read
  yet). Names and scope only, never contents, and no overall verdict. A read-only web rule
  is marked as still sending data in request addresses and headers.
* **INTERNET**: each egress rule with its ports and whether it is full, read-only
  or a service on this host. With no rules the table is left out: the summary says that
  every outbound connection is refused.
* **VM ROUTES**: each route to or from another VM with its status, joined from
  both policies as on the Network screen (Allowed, Waiting, Remote, Blocked or
  Unavailable, and the side that is missing). `v` opens the VM's rules in Access ›
  VM Rules; Network › Routes removes or adds a route.
* **CREDENTIALS**: the credential-swap rules: the secret's name, where it may be
  sent, and the header. Never values.
* **THIS HOST** and **LIMITS**: the host ports the VM may reach, its open
  forwards, the connect rate, the inspection limit and the byte budget.
* **BLOCKED AND FAILED**: the policy router's last refusals, the same destination and reason
  folded into one row with a count. These are recent observations, cleared on
  router restart. Each says what it means for this VM, read
  from its policy: that a rule names the host but not the port, that no rule
  names it, that a port is blocked for every VM, which side of a VM route is
  missing (the route, the other VM's listen rule, end-to-end encryption, a VM
  that is not running or not visible), or which limit was reached.

### Security

Each check with **what the evidence supports** and its source:

| State | Meaning |
| --- | --- |
| Verified | The host observed it, or a TPM quote proved it (Channel, Isolation from the guest's own report, TPM after `t`). |
| Configured | The host set it up. The guest does not confirm it (E2E, Scratch, Inspect). |
| Pending | Not complete yet: the guest agent has not enrolled, or no quote was requested yet. |
| Failed | Checked, and wrong (a failed attestation, a network leak). |
| Unavailable | Wanted but not there, for example a required TPM that is missing. |
| Disabled by policy | The policy opted out of it. |
| Not applicable | An imported disk without the guest agent, or no scratch disk. |
| Not running | A stopped VM has nothing to check. The policy column shows what it asks for. |

Below the checks: the policy's own settings (tier, rollback protection, vault
sealing, VRAM wipe) with the **whole policy hash** and whether it is the
saved or the in-force policy, and the **last attestation** of this session, kept
apart from the policy hash. `t` runs one. A quote of an earlier process of the VM
is not shown after a restart.

### Resources

**Allocated by the policy** (vCPUs, memory, scratch and vault size, PIDs, GPU),
**in use (guest report)**, **on this host** (image, owner, uptime, what the VM's
process takes, GPU, process and address) and **volumes**. The guest's report is
named as the source: a VM whose agent does not answer shows that instead of
numbers.

### Logs

The console log of the VM (`l`), as before, now one of the sections.

### New VM

Click **New** in the bottom row or press `n` to open the New VM screen (new_vm.go,
new_vm_groups.go). It opens filled in: the installed `debian` image, its saved policy, and a
free label and hostname made from the image ("Debian", "Debian 2" and so on). The default
image is never replaced by another: when it is not installed, the form says so and **Image**
waits. A template chosen later replaces the default image, as it replaces a template's.

Label, Hostname, Project and Image are rows of their own. The other settings are in groups
(Policy, Resources, Storage, Network, Access, Checks) whose line sums up their settings; Enter
or Right opens a group, Left closes it, and a group that holds the selected row stays open.
Click a setting to select it and click it again to change it, or use Up and Down and then
Enter. Click **Review Policy** or press `v` to review the whole policy. Esc leaves the form
without saving. Read-only mode disables New VM.

Under the groups are the actions, each with its key: **Create and Connect** (`c`), **Create
and Start** (`y`) and **Save Stopped** (`s`). Left and Right choose one and Enter runs it; a
click runs the one clicked. Create and Connect is left out, with the reason, when the policy
gives this host no SSH port or no `ssh` client is installed (checked at most every two
seconds). In a narrow window the actions read Connect, Start and Save.

The label is the name you see, up to 128 characters of any text, and you can edit it later
(`R` on Machines). The hostname is how other VMs, the router and `scuro ssh` reach the VM. It
is made from the label (Auto) unless you type one (Manual), and it never changes once the VM is
saved. "3D Renderer" becomes `vm-3d-renderer`, since a hostname starts with a letter. Auto skips
a hostname that a VM, a saved VM, a kept vault or an imported disk already has. The hostname
shown is the one saved: when another VM takes it while the form is open, **Hostname** turns
yellow with the next free one, and Save waits until you select **Hostname** and choose again.
The daemon checks the hostname again when it saves the VM, and refuses one that was taken
meanwhile; it never picks another or replaces a saved VM.

**Settings** reads **Valid** when the settings make a valid policy, or **Not Ready** with what is
missing: a label, an image, a vault the image needs, or an SSH key when the image takes one
for login and `~/.ssh` has none. It reads **Warning** when the policy leaves out a software
source or the host login that the image needs, and says which; the VM can still be saved.
**Valid** does not mean that the host has room for the VM:
**Capacity** reads **Unchecked** until you press Enter on it or `p`, then **Available** or
**Insufficient**. Any change makes it **Unchecked** again, and every start checks once more.

If a removed VM kept its vault, set **Hostname** to that VM's hostname (Manual), select the
same image and set **Reuse Vault** to **Yes**. The kept vault is attached by **Create and Start**
or **Create and Connect** only. You can change vCPUs, memory, and ordinary network rules. The vault needs the recorded
boot files and settings. For example, a change to scratch encryption can require a vault
upgrade. See [Reuse a vault](../../docs/storage.md#reuse-a-vault).

| Setting | Choices |
| --- | --- |
| Label | Any text of up to 128 characters, without spaces at the ends |
| Hostname | Auto (made from the label), or Manual: 1 to 63 characters, a-z, 0-9 and `-`, starting with a letter, that no VM uses |
| Project | None, or a [project](../../docs/projects.md) the VM joins when it is saved. Set already when you press `n` in an open project. |
| Image | Select an installed image that can start. For an unavailable image, the dashboard shows the reason. |
| Start From | Blank Policy, or a saved policy. The form keeps the rules shown at the time you select it. |
| vCPUs, Memory | 1 to 16 vCPUs and 512 MiB to 32 GiB of memory |
| Vault | None, 4, 6, 8, 16, 32 or 64 GiB: the disk that stays between runs |
| Scratch | None, 128 MiB, 1, 4 or 16 GiB: the encrypted disk emptied every run |
| Internet | None, Image Sources Only (for an image that installs software), Web Read-Only, Debian Sources, Named Hosts · Read-Only, Named Hosts · Full Access, or From the Template |
| Image Sources | Shown for an image that installs software on its first start: Allowed (read-only HTTPS to its sources), Not Allowed, or Reached when the Internet setting already reaches them |
| Host SSH | Allow or remove SSH access from this host. Any VM-to-VM SSH rules are kept. |
| GPU | None, or a card on the host (its whole IOMMU group goes to the VM) |
| Export File | No, or Yes: also writes the policy as HOSTNAME.json for later VMs. The VM keeps its own copy either way. |

Under the settings the policy reads as it will run, in the same plain words as the
policy page. An image can say, in its signed manifest, what its workload cannot run without:
a vault (a system image keeps its whole system there), a scratch disk, the software
sources it installs from on its first start, and ssh from this host. Choosing it fills
missing storage (4 GiB for a vault and 128 MiB for scratch). On a blank form it also suggests
read-only HTTPS access to the declared sources, so **Internet** reads **Image Sources Only**, and
host SSH when the image takes a login. A template and your own **Internet** or **Host SSH** choice are kept as they are:
**Internet** None makes a policy with no egress at all. When the policy leaves out something
the image needs, **Image Sources** or **Host SSH** reads **Not Allowed** or **Off** in yellow,
**Settings** reads **Warning**, and Enter on that row adds exactly that rule. The VM can still be
saved without it, as with `scuro create`. The VM keeps
its own policy copy.

For a first Debian VM, select the `debian` image and check the file shown in **Start From**.
The dashboard looks for `debian.json` in `SCURO_POLICY_PATH`, then your personal policy
directory, then `/etc/scuro/policies`, in the same order as `scuro create -from`. If host SSH is enabled, saving checks that a public key is available.
Follow the console and use `scuro ssh @HOSTNAME` once SSH is ready.
[Debian first boot](../../docs/debian.md)

`r` on a policy file (Access › Policy Files) or on an image (Assets › Images) opens this same
screen with them filled in: the policy as **Start From** and the image named like it, or the
image and the policy named like it, and a label made from the image; all of it can still change.

**Create and Start** works in the order `scuro create -start` uses: it saves the VM, adds it to
the project, then starts the saved VM. When a step fails, the message says what was done: a VM
that could not join its project stays saved and is not started. Only a start that attaches a
kept vault saves and starts in one step. **Export File** writes the policy file once the VM is
saved, and a file that cannot be written is reported on its own.

Once started, the VM's console log opens, as for any new VM.

**Create and Connect** (connect.go) does the same start, once, then gives the terminal to
`scuro ssh -instance ID @HOSTNAME` for the boot that started (the instance ID comes from the
start's answer, as the list may not show the new boot yet). The session is the one the
command line opens: the same wait, login name, host key checks and messages. When it ends,
the dashboard takes the terminal back, returns to Machines with the VM selected and reads the
list again. The message says how the session ended: SSH ended, Cancelled (Ctrl-C), or SSH
could not connect or log in (status 255). None of them stops the VM. After a failure, the
output stays on screen until Enter.

`o` on Machines or in the details uses the same session: **Open Terminal** on a running VM
(pinned to the row's boot, so a VM replaced since is refused), **Start and Connect** on a
stopped one (a start of the definition the row shows, then the session). A paused VM is not
resumed by it. The key shows only for a VM whose policy gives this host an SSH port.

## Network screen

`3` shows who can reach what, in five sections (Left/Right switch): Routes,
Host Access, Forwards, Peers and Interfaces.

**Routes** is the one place for a route between VMs: its details, the removal
of its rules, and a new connection. It joins the policies of both ends of every
VM-to-VM connection. Compare the permissions on both ends: a route needs the
caller's `routes` entry, the callee's `listen` entry naming the caller, and the
same end-to-end setting on both. The table shows permissions, not a test of a
connection.

| Status | Meaning |
| --- | --- |
| Allowed | both sides agree and both VMs are running. Scuro does not test the connection |
| Waiting | both sides agree. A VM is not running. The note says which |
| Remote | this VM's rule names a VM on another host. The other host is not asked |
| Blocked | one side is missing. The note says which |
| Unavailable | **Destination unavailable**: a policy of this account still names a VM whose policy this account cannot read. **Caller unavailable**: a listen rule still names such a VM as a caller |

An unavailable end may have been removed, may belong to another account, or may
have a policy that cannot be read. The dashboard says nothing more about it than
the rule in your own VM's policy. You see the network rules of your own VMs
only (root sees all).

The explanation of the selected route shows under the list.

| Key | Does |
| --- | --- |
| Enter | **Details**: both ends, the status and what it means, with Remove Rule and Open VM |
| `x` | **Remove Rule**: reads and checks the change, then shows a review with Back selected |
| `n` | **Connect**: choose the caller, the VM it may reach and the port, then review |
| `f` | **Show**: All, Needs Review (Blocked and Unavailable), Waiting, Remote or Host Forwards |

The section row counts the routes and how many need review. With a filter, or
the routes of one VM, it counts how many of all are shown, and a line above the
list names what is shown.

The removal review lists each VM whose policy changes and how, the unavailable
end as "No change to this VM", the personal projects that list the route, the
other rules of those VMs that stay, and "Policy files: No changes". A listen
entry goes only with its last caller, and the `local_ports` that only served it
go with it. A change that a running VM cannot take is named before anything is
written (**Stop required**): stop the VM first. Scuro never stops a VM by itself.

When a project lists the route, **Remove Rule** also removes the project entry
and **Remove Rule Only** leaves it. **Connect** needs no project. When both
VMs are members of a project that does not list the route, the review offers
**Connect and List in PROJECT** next to **Connect**.

The worker reads the policies again before it writes and refuses a change that
differs from the review. Each step is recorded in Activity as Completed,
Partial (live but not saved), Failed, Unknown or Skipped. Nothing is undone by
itself; review the route again to finish. The projects of the VMs are checked
again afterwards.

`host` as the source means a forward from this machine is allowed.
**Routes** also shows outgoing remote permissions and incoming `PEER/VM`
permissions. Their status is **Remote**: the dashboard has not checked the other
host's policy or availability. A configured permission is not proof of a live link.

**Host Access** lists the ports on this machine and the private ranges that VMs
ask for (`host_services` and `internal` egress rules), next to the host
firewall: Open, Closed, or Not set up. Both must say yes before a VM can reach
them. A request that a wider firewall range allows shows **Covered by** that
range. Ports or ranges open in the firewall that no visible VM asks for show
"Open. No visible VM asks for it". The firewall's settings file is
world-readable, so looking needs no privilege. After a failed read the rows are
not offered for changes.

| Key | Does |
| --- | --- |
| `a` | **Allow in Firewall**: review the rule and the VMs that ask for it, then allow it |
| `d` | **Remove Allowance**: review the VMs that lose it, then remove the firewall rule |

On a request that is covered by a wider range, `d` explains that removing the
request alone would change nothing, and offers the review of the wider range
separately. Every review starts on Back, and notes that the firewall is shared
by every VM on the host. The dashboard then steps aside, runs the same code as
`scuro firewall allow-host-port` and its siblings (nft checks the new rules
before they load and keeps running VMs active). The sudo prompt asks for your
password in your terminal. The dashboard never sees the password, and returns
when you press Enter. VM policies stay as they are.

**Forwards** lists your background forwards with their state and local address.
Foreground forwards operate outside systemd. The list excludes connection counts.

| Key | Does |
| --- | --- |
| Enter | **Details**: local address → VM:port, the state, Close Forward and Open VM |
| `n` | open a forward: choose a port that a running VM's policy lets this machine reach (not one that is forwarded already), then confirm |
| `d` | close the selected forward |

A new forward listens on `127.0.0.1` at the same port number and is protected by a key made
for this run (as `scuro forward -d`). The list shows each forward's key file.

**Peers** lists the hosts paired with this one ([peers](../../docs/peers.md)): name, how it is
reached, address, a short fingerprint and the day it was paired.
Enter shows the full fingerprint, the pairing date and the local routes that name
the peer, with **View Routes**. Pairing is a trust record, not a check that the
host answers. Pairing, changing an address and removing a peer happen on the
command line, as root.

**Interfaces** lists the host interfaces: the physical network links with type
(Ethernet or Wi-Fi), state, speed and driver. Enter shows one in full. Bridges,
VM taps and other virtual links are left out. VMs have no network interface of
their own: they reach the network only through the router.

In read-only mode all of this is view-only.

## Assets screen

`4` shows what Scuro keeps on this host to build and boot VMs, in four sections that
Left and Right switch between, under the screen names as on the Network screen.

| Section | Rows | Columns |
| --- | --- | --- |
| Images | installed boot images | tier, release, who signed it, which VMs use it (running or saved), status |
| Kernels | the guest kernels (CPU and GPU) | version, signed release, how many images boot each, status |
| Vaults | persistent encrypted disks ([storage](../../docs/storage.md#vaults)) | size, protection, owner, in use or idle, and the VM of that name |
| Disks | own disks of VMs from imported images ([importing](../../docs/import.md)) | size, image, kept or until stop, owner, state, and the VM |

An image that can start shows **Ready**. Other images show why startup is unavailable. For example, the image is unsigned, below the release floor, or from an untrusted publisher.

A vault or disk without its VM definition shows **No VM** in yellow. It still holds data. The **Vaults** section shows **Not encrypted** in yellow if the policy disables encryption. The **Images** section shows the kernel version in **KERNEL**. It marks an older kernel **Older** in yellow.

The **Kernels** section lists the CPU and GPU guest kernels. It shows each version, signed release, number of images, and status. The status can be **Trusted Publisher** or **Custom**. A GPU kernel is optional. Missing CPU kernels or verification failures require attention. The dashboard reports images that use an older kernel below the table.

`scuro kernel ls` shows the same data. Run `scuro kernel ls -details` to see publisher, hash, and path details. To install a signed release, run `sudo scuro kernel install KIND BUNDLE.tar`. To build a custom kernel, run `scuro kernel build`.

| Key | Does |
| --- | --- |
| Up/Down, Left/Right | choose a row, switch section |
| `d` | remove the selected image, delete the selected vault or disk (see below) |
| `s` (Images) | sign an image that has no release number with your own key (asks first) |
| `p` (Images) | **Review Unusable**: list every image that cannot start, each with why, and remove exactly those after the whole list has been shown. Images are the host's: the review says so whatever project Home shows |
| `r` (Images) | New VM with the selected image (and the policy named like it) |
| Enter (Vaults) | show protection, usage where available and recorded boot requirements |
| `g` (Vaults) | generate a private and a public recovery key in a new directory |
| `b` (Vaults) | back up a stopped encrypted vault to a new file with its public recovery key |
| `v` (Vaults) | **Verify Backup**: check an existing backup with a private recovery key file. This does not test that the guest can unlock it |
| `r` (Vaults) | Restore the vault with its original name at a destination that is empty. The operation does not start a VM. |

The dashboard asks for confirmation before it removes an image. It rejects removal when a VM uses that image. It lists the VMs that use it.

Deleting a vault removes local data and TPM state. Recovery requires a usable backup and compatible boot software. Deleting a disk removes its local data. Stop the VM before you delete its storage. To confirm, enter the VM name. Press Esc to cancel.

Image signing uses the same code as `scuro image sign` and the key in your home directory. The root helper checks the signature against its trusted keys.

The daemon applies the same ownership rules as it applies to CLI requests. You can see and delete your own vaults and disks. Host root can see and delete all vaults and disks. An image signer or host root can remove the image.

For a backup, enter the backup path and the path to `recipient.pub`.
To verify or restore the backup, use the matching `identity.key`. The
dashboard shows the recovery fingerprint after key generation, a backup,
or verification. Use `~/` at the start of a path to refer to your home
directory. See [Backups](../../docs/storage.md#back-up-a-vault) for key handling and limits. A policy creates a vault with `resources.vault_mib`. The dashboard lists vaults and disks.

For an encrypted vault, press `u` to plan a vault upgrade. Stop the VM before you start. The first press measures the new boot and reports changes. Scuro starts the VM briefly for measurement without starting the workload.

Press `u` again to confirm the upgrade. The vault details show **Planned** and then **Ready for the next start**, or they show an error. If the new boot fails before Scuro commits the key, stop the VM. Press **B** in the vault details to start the previous boot. A regular start tries the approved boot again. See [Vaults](../../docs/storage.md#vaults).

In read-only mode, you can see the sections and vault details. You can verify a backup file. The dashboard disables operations that change VM state or its resources.

## Access screen

`5` has four sections: **VM Rules**, **Policy Files**, **Secrets** and **VM Protections**.

### VM Rules section

**VM Rules** opens first. It lists each VM whose policy this account can read,
running or stopped, with its state and which rules these are: **In Effect Now**
(running), **Saved for Next Start** (stopped), **Save Pending** (an apply whose
save for the next start did not complete) or **Unavailable** (the policy cannot
be read). Under the list, the selected VM's rules are counted: outgoing and
incoming routes (with unavailable ends), internet destinations, host ports and
ranges, secrets, host commands and network activity.

| Key | Does |
| --- | --- |
| Enter | the VM's Reach details in Machines |
| `P` | **Apply Policy File**: choose a policy file, review, then apply (below). In read-only mode, **Compare With File** shows the same review and changes nothing |
| `s` | **Save Policy As**: save the VM's rules as a new file in `~/.config/scuro/policies` (no name typed: `HOSTNAME.json`). An existing file is never replaced, and the list stays on VM Rules |
| `o` | **Show Routes**: the VM's routes in Network › Routes |

**VM Rules** is also in the actions menu (`a`, key `v`) of a VM and on its Reach
details (`v`).

### Policy Files section

**Policy Files** lists the policy files you can use as templates: the same directories as
`scuro create -from` (`$SCURO_POLICY_PATH`, `~/.config/scuro/policies`,
`/etc/scuro/policies`). Each file is checked with the parser the daemon uses. A row is a file,
not a VM: editing a file changes no VM, and any valid file can be applied to any VM you manage.

| Column | Shows |
| --- | --- |
| POLICY FILE | the file name, with its directory when two directories hold a file of that name |
| CHECK | Valid, Invalid with the number of problems, or Unreadable. Open the file to see each problem |
| HOSTNAME IN FILE | the `name` in the file. A VM that gets this policy keeps its own hostname |
| DIRECTORY | the policy directory that holds the file, and its origin: System (`/etc/scuro/policies`), Personal (`~/.config/scuro/policies`) or Custom, with Read-Only when this account cannot change it |

Enter opens a file: its path, the hostname in the file and its rules in plain words (the same
text as `scuro policy show`). A protection that the file turns off is yellow.

When the policy has routes or listen rules, the page also checks them against the policy files
of the VMs at the other ends, as `scuro policy routes` does. This compares files, not running
VMs. The file for a VM is the one that
`scuro create -from` would use: NAME.json in the first policy directory that has it, also when it
is a link. If that file cannot be read, is not valid, is the policy of another VM or is past the
first 200 files, no other file takes its place: the route is Unknown, and the page says why.
Only when no directory has NAME.json is the one file that names the VM used, and the page shows
its path. When several files name the VM and none is NAME.json, the page chooses none: the
route is Ambiguous and the files are listed. Each route shows Agreed, Blocked, Unknown, Ambiguous
or Remote, and a blocked route names the file and the smallest change that unblocks it.
Nothing is started, tested or changed.

The list holds the policy files, and the links to policy files, of every policy directory. If a
directory or a file cannot be read, or there are more than 200 policy files, a line above the
list says so: the list is then not complete. A file that was read but is not valid is in the
list with its problems. If the policies of the VMs cannot be read, a line above the list says
so: the files stay listed, and Apply to VM waits until the VMs can be read.

| Key (on the list and on a file) | Does |
| --- | --- |
| Enter | open the file (list only) |
| `a` | **Apply to VM**: choose a VM, review, then apply (below) |
| `e` | edit the file in `$VISUAL` or `$EDITOR` (then nano or vi). The dashboard steps aside, checks the file again when you come back and says whether it changed. Editing changes no VM. On a read-only file, `e` offers Back, View VM Rules and **Make Personal Copy**, which names the new path first and never replaces a file |
| `c` | copy the file byte for byte under a new file name. The copy keeps the hostname in the file and never creates or changes a VM |
| `n` | new policy file (list only): type the file name, which is also the hostname in the file, then choose None, Web Read-Only, Debian Sources, Named Hosts · Read-Only or Named Hosts · Full Access (the last two ask for HOST:PORT entries). The starting policies are those of `scuro policy new` |
| `r` | New VM with the file as its template (see below) |

The dashboard writes a new file to the first writable policy directory, and a copy to the directory
of the source file first. It keeps any existing file and selects the new one. Press `e` to edit
it.

`r` opens [New VM](#new-vm) with the file as **Start From** and the image named like the
policy, and asks for the label. The new VM's hostname is made from the label, so a VM that has
the policy's name already is never replaced. The same form opens from the other side: on the
Assets screen, `r` on an image.

### Apply a policy file to a VM

`a` on a file, or **Apply Policy File** (`P`) on a VM in Machines or VM Rules, opens the same steps.
The files are read again first. A VM replaced under the same name while they are read, or
before a return with Back, is not followed: choose it again.

1. **Choose.** From a file, choose the VM: the list holds the running and stopped VMs this
   account can manage (root sees all). The VM whose hostname is in the file is marked
   **Hostname in File** and selected first, but you still choose. From a VM, choose the file.
2. **Copy.** The VM gets a copy of the file that carries its own hostname. The file stays as
   it is, and nothing links the VM to the file afterwards. A file whose routes or listen
   entries name the chosen VM would make that VM connect to itself, so it is refused.
3. **Review.** The daemon previews the change, which changes nothing. The review shows the
   file, the VM, the hostname in the file and in the copy, when the change applies, each
   change, and the routes checked against the other VMs' policy files. **Back** is first and
   selected. A protection turned off is flagged. Unless the daemon finds that the change only
   takes access away, the review says that it may add access.
4. **Apply.** **Apply Now** for a running VM, or **Save for Next Start** for a stopped one,
   sends exactly the text reviewed. If the file, the VM or the VM's policy changed since the
   review, nothing changes: review again.

What can change while a VM runs is the daemon's decision, as for `scuro policy apply`: most of
the network section (rules, read-only flags, routes, listen entries, bandwidth, byte budget,
rate of inspected requests, connect rate) and `host_exec`. Some network settings are fixed at
start (secure channel, end-to-end encryption, secrets, local ports), as are the image,
resources, boot, GPU and volumes. For such a change the review says **Stop required**, names the
setting and offers to open the VM in Machines, so that you can stop it. A stopped VM takes the whole new policy at
its next start.

| Result | Means |
| --- | --- |
| Applied FILE to VM | the running VM uses the new rules, and they are saved for its next start. The result counts the changes and the open connections that the new rules closed |
| Saved FILE for the next start of VM | the stopped VM starts with the new policy |
| No changes for VM | the VM already has these rules |
| Partial | the rules are active now but could not be saved for the next start, so a restart would restore the previous rules. Fix the cause, then choose Apply to VM again: the review offers **Save for Next Start**, which saves the rules in force without changing them |

Activity records each apply with the VM as its target. A preview makes no record. The projects
that list the VM are checked again after the change. An earlier Partial is named in a review
only while the preview still shows the rules unsaved, for the same VM and instance.

In read-only mode, `a` is **Compare With VM**: choose a VM and see how the file differs from
its policy in force, rule by rule. Nothing is sent, edited or applied.

### Secrets section

Open Access (`5`), then Secrets (`]` twice, or Right). It lists credentials stored
on this host for [credential swap](../../docs/secrets.md): name, type, saved version,
which VMs use it (running or saved, same owner), set time and storage (host
TPM or private file). Root sees all owners. Other users see their own records.
Narrow windows show fewer columns. Press Enter to open the full metadata page.

| Key | Does |
| --- | --- |
| Up/Down | choose a secret |
| Enter | open the selected secret (its own page) |
| `n` | new secret: name, type, then its details |

Choose **General**, **API key** (the default), or **Login** using arrows or Tab.
General and API key each accept one hidden value. Login asks for a visible
username and a hidden password, and saves both together. Press Enter to select the type.
The password or single-value prompt does not echo text or dots.
Enter stores it and Esc cancels. Values are 1–4096 bytes on one line. An oversized
entry is refused rather than stored as a truncated prefix. Creating a new name
cannot replace a record created by another client while the form was open.

A secret's page shows its type, saved version, field names, protection, set time,
owner and VM usage. Storage reads Encrypted or Not encrypted. It never loads a stored value.
Press Up or Down to select a secret. Use PgUp, PgDn, Home, or End to scroll long pages, and
Esc goes back.

| Key (on the page) | Does |
| --- | --- |
| `e` | Change a value or enter both Login fields again. The dashboard checks the saved revision for typed secrets. |
| `u` | **Used By**: the VMs whose policies name the secret. Choosing one opens its VM Rules |
| `d` | remove it (asks first, and names the VMs that use it) |

Rotation keeps the record's type. If a typed record changes after the edit
starts, the dashboard or daemon rejects the replacement. Examine its
refreshed metadata before entering the replacement again.

Host swaps read the current value on subsequent requests. Guest-agent swaps and
`verify` workloads hold copies and need a VM restart after rotation. A credential
type grants no network access and no additional consumer.
Login supports HTTP Basic sign-in over HTTPS. Website forms and SSH keys are outside this feature. See [secrets](../../docs/secrets.md#a-login-http-basic).

Values go straight to the daemon over the same management API as the CLI.
The dashboard clears editable input buffers on submission, cancellation, and exit. Completed
request payloads are dropped before results enter the UI. Go strings and transport
buffers remain ordinary memory. Nothing here protects a value from an already
compromised terminal. In read-only mode metadata and scrolling work, while
creation, rotation and deletion are disabled.

Update the host CLI, daemon and helper together before using these forms.
Unavailable typed metadata disables credential changes. There is no fallback
that silently converts or overwrites a typed record. See [secrets](../../docs/secrets.md)
for storage protection, format compatibility and CLI file/JSON import.

### Network Activity section (Network › Network Activity)

The last section of Network shows what your running VMs did with sites outside, newest first:
when it was last seen, the VM, the destination, the result, how often, and the reason. The
result is **Blocked** (by the policy, a limit or this host), **Failed** (allowed, and it did not
work) or **Allowed** (a connection opened, which does not say what the site answered). Routes to
other VMs, ports of this host and paired hosts have rows only when they were blocked or failed.

The rows come from the policy router's memory (`OpNetActivity`), counted since the VM or the
service started. It is not a log. Lines above the list count, for each VM, the connections that
were blocked before their destination mattered, and the rows removed from a full list. With an
older service the section shows only its recent refusals and says so. The VMs are read every 10
seconds while the section is shown, and the selection stays on its row.

| Key | Does |
| --- | --- |
| Enter | **Details**: what the result means for that VM's policy and routes, with Allow Read-Only when the daemon can add that rule, View VM Rules, View Route when a route of the VM names the destination, Only This VM and Only This Destination |
| `f` | **Show**: all activity, what was blocked or failed, or only the selected row's VM or destination. A choice replaces the one before |

**Allow Read-Only** asks the daemon for a preview (`OpAllowRead`), shows every change to the rules
in force and to the policy for the next start, and has Back selected. The change is bound to the
preview and to that boot of the VM, so the daemon refuses it when anything changed since.
Read-only mode does not offer it.

## Host screen

Press `6` to see host information and resources that are available for VMs.
Wide windows show the panels side by side. Narrow windows stack the panels.
When the panels do not fit, press Up, Down, PgUp, or PgDn to scroll.

| Panel | Shows |
| --- | --- |
| AVAILABLE | threads not promised to VMs, memory free, memory promised to VMs, free space for images and disks |
| SYSTEM | machine (vendor and product, or the board), firmware, operating system, kernel, uptime |
| PROCESSOR | model, cores and threads, top clock, use, load average, temperature |
| MEMORY | total, use, free, what the VMs hold, swap when there is any |
| GRAPHICS | each card: model, PCI address and id, driver, PCIe link (and its maximum), memory and temperature when the driver reports them |
| STORAGE | Physical drives with size, type, and model. Filesystem usage for images and disks. |
| NETWORK | physical links: type, state, speed |
| VIRTUALIZATION | CPU extension, KVM, IOMMU groups, host TPM, SEV or TDX |

The numbers update with the screen (see Settings or `-interval` for the refresh interval). The list of cards and links is read again every 30 seconds, and at once when a VM changes state. *Promised* is the sum of
the vCPUs and memory the running VMs were started with (from their processes). The *free* value
is what the kernel reports as available, so a VM that has not touched its memory yet does
not count against it. When more vCPUs are promised than the host has threads, the line is
yellow. Missing KVM or IOMMU is yellow: VMs lose something without it.

Everything is read by the dashboard itself from `/proc` and `/sys` (no extra process, no
daemon request, no new dependency), so it shows the machine the dashboard runs on and
works in read-only mode. Names from the hardware (firmware strings, device models) are
cleaned like all other text before they are drawn. Graphics card names come from the
`pci.ids` list the distribution ships (`hwdata` or `pciutils`), or from the NVIDIA driver
when it is loaded. Without either driver, the dashboard shows the GPU vendor and ID.

### Host sections

Left and Right switch between the sections of the Host screen:

| Section | Rows | Columns |
| --- | --- | --- |
| Overview | the panels above (`r` refreshes) | |
| GPUs | graphics cards on the host | PCI address, model, PCIe link, id, IOMMU group, driver, state and a short note |
| Drives | the host's physical drives (read-only) | name, size, type (NVMe, SSD, HDD, Removable) and model, under a line with the space left for images and disks |
| Doctor | the checks of `scuro doctor` | group (Required, Image Builds, Optional), level (OK, Warning, Error) and the check |

**VM Protections** (under Access) shows each VM's protections as the VM reports them now: green when the protection holds,
yellow when it is off or not proven. ATTEST is `Not Checked` until `t` on the Machines screen
attests the VM in this session. Doctor runs the same checks as `scuro doctor`, every 60 seconds
while shown. Each check shows a corrective action. Run `scuro doctor` to see the commands.

A card's state is Free (ready for the next VM), Held (a running VM has it), Dirty (free, but
wiped before the next VM), Quarantined (a VM ended and the card could not be reset, so it is kept
back, in red), Host (a host driver has it) or Blocked (preflight found a problem, shown in the
note). It is the same data as `scuro gpu ls`. `t` and `g` act on the selected card, and do what `scuro gpu take CARD` and `scuro gpu give CARD`
do: the dashboard steps aside for the normal password prompt and returns on Enter. Taking the
GPU stops the desktop, including the screen you are looking at if this is the machine's own
display, so do that over ssh. If a monitor is connected to the card, the card returns after 60
seconds unless you run `scuro gpu keep` from another terminal.

| Key | Does |
| --- | --- |
| `t` (GPUs) | **Take for VMs**: hand the GPU to VMs. The desktop can stop (asks in red, then for your password) |
| `g` (GPUs) | **Give Back to Host**: return the GPU to the host. The dashboard rejects the request while a VM uses the GPU. Confirm the action and enter your password. |

## Help (`?`)

`?` shows the keys of the screen it was opened from, then the keys that work everywhere, as one
table: GROUP, KEY, ACTION, DESCRIPTION. A VM's details and the New VM steps have their own.
Up, Down, PgUp and PgDn scroll it in a small window. Press another key to return to the previous screen
opened. The lifecycle rows are read from the same table as the key line, so the two agree.

## Activity mark

While an action runs (stopping a VM, signing an image), the bottom line shows a turning mark,
what is being done and, after a few seconds, for how long: `/ Stopping web...  12s`. The line
stays while the action continues. An error can replace the action status. A list that has not
arrived yet shows the same mark before `Loading...`. The screen is redrawn for the mark only
while one is showing. Settings can turn the mark off. The text stays.

## Controls section (`!`)

The last section of Host holds the incident controls, and `!` opens it from every screen. They
are kept apart from the preferences so they are never one key from the color theme. **Controls** shows live daemon state and confirms
network blocking/restoration and VM pausing/resumption. The default scope is **My VMs**.
Host root can select **Whole Host**. The header shows each active block and pause.
The table separates each control's current status from its **Enter** action.
**Enter Review** opens the confirmation before a workload change. If a VM pause
already blocks traffic, **Add network block** creates a separate block that
remains after resuming the VMs. Read-only mode shows **View only** for changes.
See [running VMs](../../docs/running-vms.md#block-the-network-or-pause-all-vms) for scope, recovery and GPU limits.

## Settings screen

`7` holds your presentation preferences: Up/Down selects a setting, Enter opens its values,
and a change applies at once.

| Setting | Values | Description |
| --- | --- | --- |
| Theme | **Terminal**, or one of 10 themes | the colors of the dashboard (see Themes) |
| Time Format | **24-Hour**, 12-Hour | how times of day are written |
| Startup Screen | Home, **Machines**, Network, Assets, Access, Host | the screen the dashboard opens on |
| Default Machine View | **Active**, All | the VMs the Machines screen shows first. Active is running and paused |
| Machine Sort Order | **As Listed**, Hostname, State, Uptime | the order of the Machines list. The selection stays on its VM |
| After VM Start | **Console Log**, List | what follows the start of a new VM: its console log, or stay on the list |
| Refresh Interval | 1, **2**, 5, 10, 30 seconds | how often the lists are read again |
| Message Duration | 3, **6**, 12, 30 seconds | how long a result stays on the bottom line. An error stays twice as long |
| Progress Spinner | **On**, Off | the turning mark while something runs or loads |
| Mouse | **On**, Off | the wheel and presses of the left button (see Terminal support) |
| Read-Only Mode | **Off**, On | nothing can be changed except these settings |
| Read-Only After Inactivity | **Off**, 5, 15, 30, 60 minutes | read-only after this long without a key |

Defaults are in bold. The choices are kept in `dashboard.json` in your configuration directory
(`~/.config/scuro`, or `$XDG_CONFIG_HOME/scuro`), readable by you only. The file holds nothing
secret and nothing in it reaches the daemon or a VM. It is read strictly: with an unknown field
or a value that is not in the table, the dashboard starts with the defaults and says so. If it
cannot be written, a change holds for the session and the bottom line says why.

A value given when the dashboard is started (`-interval`, `-read-only`,
`SCURO_DASHBOARD_READONLY=1`) holds for that session: Settings shows it as *set at start* and
does not change it. Read-only mode turned on in Settings can be turned off there again, which
fits its purpose (to prevent accidental changes). Start with `-read-only` for a screen that must stay so.

### Read-Only After Inactivity

With **Read-Only After Inactivity**, a dashboard left open becomes read-only after the chosen time
without a key. The header says READ ONLY (IDLE), anything half typed (a secret, a name) or half
asked is dropped, and `u` resumes editing. Like read-only mode it guards against slips at a screen
left open. It does not authenticate anyone and does not hide the screen, and the daemon's owner
checks stay the authority.

### Themes

Without a theme the dashboard uses the sixteen colors of the terminal, as before. A theme draws
the whole screen in its own background, foreground and sixteen colors, as 24-bit color, so it
looks the same in every terminal that supports 24-bit color (most current terminals). Other terminals use the nearest of 256 colors. See Terminal support. The Theme list previews the selected theme. Press Enter to keep it. Press Esc to restore the previous theme. Every color of a theme, and its text color, is drawn with a
contrast of at least 4.5:1 against the theme's background, also after rounding to 256 colors: a
color below that is drawn as the nearest lighter shade (on a dark theme) or darker shade (on a
light one) that reaches it. This holds for the bundled themes only, never for the terminal's own
palette. Meanings do
not change: red is still danger, in the theme's red. `NO_COLOR` turns themes off with the rest of
the color.

The 12 themes include two original Scuro palettes aligned with Scuro Desktop and Scuro.io
(Scuro Dark, the default on 256-color and truecolor terminals, and Scuro Light) and 10
third-party palettes (IR Black, GitHub Dark, Catppuccin Mocha, Dracula, Gruvbox Dark, Nord,
Solarized Dark, Zenburn, GitHub Light and Gruvbox Light). Choosing Terminal keeps the
terminal's own colors, which are also used automatically on 16-color and Linux consoles. A
saved theme that is no longer offered falls back to Terminal. The 10 third-party palettes come
from the Gogh collection (https://github.com/Gogh-Co/Gogh, MIT or Apache-2.0) and are built
into the program as a table (`internal/dashboard/palettes.go`). The dashboard uses only the
color values.

## Read-only mode

`scuro dashboard -read-only` (or `SCURO_DASHBOARD_READONLY=1`) shows everything
but changes nothing: stopping, starting, restarting, pausing, forgetting, starting from a
policy or image, new and cloned policies, the GPU hand-over, opening forwards and changing secrets
are off, the header says READ ONLY, and the key line lists only
what works. Every change goes through one check, and the request path itself
refuses anything but list, details, console output, forwards, and the
listings of secrets, network, policies, images, vaults and disks, plus the local
reading of the host's hardware. This guards against slips and suits a shared screen. It is not a
security boundary, since the daemon's owner checks stay the authority. The
default has all controls on.

Read-only mode concerns this dashboard only. It is not read-only Internet access, which a
policy grants to a VM (see [Read-only egress](../../docs/policy.md#read-only-egress)), and it is not a
read-only volume, which a VM can read but not change (see [Read-only volumes](../../docs/storage.md#read-only-volumes)).

## Questions

The dashboard shows a confirmation before it applies a change. Most confirmations are yellow.
It uses red for actions such as removing a secret, forcing a VM to stop, replacing a saved VM, or assigning a GPU.
Press `y` to confirm. Press any other key to cancel. Long confirmations can use up to four lines.

Removing a vault or a disk is confirmed by typing its VM's name. The whole question and the exact
name (**Name:**) are drawn above the field, wrapped to the window. When the window is too small to
show all of it, the field says **Resize to confirm** and only Esc works, so nothing is confirmed
unread. The typed name is checked again when Enter is pressed.

While text is typed, the terminal's own cursor shows where the next character goes, with the
terminal's own shape and blink. For a hidden value (a password, a secret) it stays after the
label and does not move, so the length does not show. On a list of choices or a yes/no question
there is no text cursor.

Messages, questions, labels and help use the wording rules of the CLI: see "Output standard" in
[cli.md](../../docs/cli.md#output-standard). A result names what was done (`Stopped web`), and an error says what cannot be done
and why (`Remove needs a stopped VM. web is running`).

When a VM changes state while you watch (for example `web: running → stopped`), the
bottom line says so. It never replaces a message already showing.

The message at the bottom after an action fades by itself, a result after about 6 seconds
and an error after about 12. Changing screen clears it, and so does Esc.

Everything the bottom line said is also kept for the session: `m` (on the Machines screen
and in the details) lists the messages with their times, errors in red, newest last. They
are not written to disk and are gone when you quit.

## Stale answers

The screen refreshes on a timer. A slow daemon is not asked again until it has answered, an
answer older than one already shown is dropped, and a selection stays on the same route,
forward, image or vault when rows above it appear or vanish. A question about a VM is tied
to that VM: if it was stopped, started, paused or restarted, or vanished, between the
question and your `y`, nothing is done and the bottom line says what changed. Ask again.

## Refresh

Each refresh (every 2 seconds by default) reads the VM list, the host's usage and the section on
screen. Reads that cost more wait longer between refreshes: background forwards, the Inventory, Attention, Network Activity and Projects
every 10 seconds, Doctor every 60 seconds, the host's cards and links every 30 seconds, and kernel verification when a kernel,
an image or a trusted key changes (and at least every 30 seconds). Opening a section, a change made
from the dashboard and a VM changing state read again at once.

A section whose read fails shows the reason. Network Activity marks results as partial
if some VM details are unavailable. Press `r` to retry the view. When a section's last good read
is older than its reads should take (a daemon that stopped answering, a read that keeps failing),
the right of the section row says so in yellow (`Last Read 5m Ago`).

## Terminal support

The dashboard draws the same screens in every terminal and uses what a terminal offers beyond
that only where it is safe. A terminal that does not know one of these simply ignores it.

| Feature | Where it is used | Otherwise |
| --- | --- | --- |
| Synchronized output | every redraw is shown as one complete frame | drawn as it arrives |
| Changed rows only | a redraw writes just the rows that differ, which keeps it small over SSH | — |
| Eighth-block bars | usage bars end in a part-filled cell, in a UTF-8 locale | whole cells |
| Braille graphs | History rows on the Host screen (processor and memory, the last 30 readings), in a UTF-8 locale | no History row |
| 24-bit themes | `COLORTERM=truecolor`, or a `TERM` that names 256 colors or a current terminal | The 256-color table, or the terminal’s own colors on the Linux console |
| Mouse | Clicks and wheel input for [navigation and actions](#using-the-mouse) | keyboard controls |

The Linux console (`TERM=linux`) gets whole-cell bars, no graphs and its own sixteen colors.

## Window size

The dashboard uses the whole window. On a narrow window it drops the least
important columns first (FWD, OWNER, GPU, HEALTH, UP, IMAGE). In a wide window, it
lengthens the usage bars, adds SCRATCH and VAULT columns, spells out the security checks and
shows full image and GPU names. The detail screen (`i`) uses one to four panel
columns, and its lists get longer on tall windows. The key line at the bottom
shortens to fit. Resizing takes effect at once.

## Security

* Every action is the same daemon request as the matching command (`scuro stop`,
  `pause`, ...), so VM owners apply: you can only change VMs you own, and a
  refusal appears in the status line. The dashboard has no extra privilege.
* Anything shown that a VM can influence (names, console output) has control
  characters replaced with `?`, so a guest cannot send escape sequences to your
  terminal.
* The terminal is restored on quit, on a closed ssh connection and on SIGTERM.
* Colors follow `NO_COLOR`. Under a bundled theme the selected row uses a tinted surface with a leading marker; in unthemed, 16-color, and `NO_COLOR` modes it uses reverse video with a leading marker.

## Not included

`scuro ssh` and `scuro cp` need your terminal for themselves, so the dashboard does not
launch them.

## The website's demo

The dashboard demo on the website is this dashboard, drawn for a sample host.
`demo_fixture_test.go` holds the host: its VMs, policies, projects, images and
checks. `TestDemoFrames` starts on the first screen, presses each demo key on each
screen it reaches, and keeps every screen once, at a wide and a narrow size. A key
that would change something is not in the demo: the demo goes as far as the question
before it. The frames are in `testdata/demo-frames.json`, which the test compares with
what the dashboard draws now. After a change to what the dashboard shows, run
`go test ./internal/dashboard -update` and commit the file with the change. The
website's `tools/build-docs.py` copies it into the site.
