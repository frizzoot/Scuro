# Dashboard

The terminal dashboard gives you a live view of your Scuro host and its VMs. You can manage VMs, policies, network access, images, vaults and GPUs from the same interface. Check which protections Scuro has verified, see why the policy router denied a connection, or review a policy change before you apply it.

Run `scuro dashboard` in a terminal on the host. To inspect the host without changing settings or VM state, run `scuro dashboard -read-only`. For remote access, replace `HOST` with the host's SSH name or address:

```sh
ssh -t HOST scuro dashboard
```

The `-t` option allocates the terminal the dashboard needs.

## Move around

Press a number key to open a screen. Press Tab or Shift-Tab for the next or previous screen. Press Left, Right, `[` or `]` to select a section of the screen. Press `?` to see the keys of the current screen. Press `q` to quit. The VMs keep running.

| Key | Screen | Sections |
| --- | --- | --- |
| `1` | Home | Inventory (one row per kind of resource), Projects, Attention, Activity (what this dashboard did and saw this session) |
| `2` | Machines | the VM list, showing Active, All or Stopped |
| `3` | Network | Routes, Host Access, Forwards, Peers, Interfaces, Network Activity |
| `4` | Assets | Images, Kernels, Vaults, Disks |
| `5` | Access | VM Rules, Policy Files, Secrets, VM Protections |
| `6` | Host | Overview, GPUs, Drives, Doctor, and Controls. Press `!` to open Controls. |
| `7` | Settings | Dashboard preferences |

The header has three rows. The first row shows the title, the host, your user and the time of the last read. The second row shows the screens. The third row shows the sections of the screen, or where you are in a page (`Machines › web › Details`). The current screen and section are in square brackets.

The bottom row shows the keys you can use now, and the result of the last action. Green is a finished action, yellow needs a look, and red is an error. Red is also the color of an action that you cannot undo. Press `m` to see all that the bottom row said in this session.

You can use the mouse in most terminals. Click a screen or a section to open it. Click a row to select it, and click it again to open it. Click a key in the bottom row to use it. Use the wheel to move or scroll. To use only the keyboard, set **Settings › Mouse** to **Off**. Most terminals let you hold Shift to select text while the mouse is on.

These keys work on every screen:

<!-- keys: General -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| General | `1 to 7` | Screens | Go to a Screen by Its Number |
| General | `!` | Controls | Host › Controls: Network Block and VM Pause |
| General | `Tab, Shift-Tab` | Next, Previous | Next or Previous Screen |
| General | `←→, [ ]` | Sections | Sections of the Current Screen |
| General | `↑↓, j k` | Select | Move the Selection |
| General | `m` | Activity | Messages and Results of This Session |
| General | `Esc` | Back | Close a Page or Clear a Message |
| General | `q` | Quit | Leave the Dashboard (VMs Keep Running) |
<!-- end of keys -->

## Home

**Inventory** is the summary of `scuro report`: one row for each kind of resource, with its count and a short breakdown. Press Enter to open the screen that lists that kind. Press `i` to split the count into its groups (for example, Running, Paused and Stopped), then open one resource. **Visibility** shows whose resources the row counts: your own, those of the host, both, or those of one project.

**Projects** lists the projects you can open, with the result of each project check. Open a project to see its members, its routes and each problem of the check. See [Projects](projects.md).

**Attention** lists only the items that need attention, errors first: a VM whose health check fails or whose protections are not as intended, an image or kernel that cannot be verified, an invalid policy file, a GPU that is Quarantined or Dirty, and a vault or disk kept without a VM (**Retained**). The line under the list shows what the item affects, and the screen that Enter opens.

**Activity** lists what this dashboard did and saw in this session.

Press `p` on Home to show one project or all of them. The project selection changes only what Home shows, never what an action changes.

<!-- keys: Home -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Home | `p` | Project | Show One Project or All on Inventory, Attention and Activity |
| Home | `Esc` | Back | After Enter, Go Back to the Previous List |
| Inventory | `Enter` | Open | List the Resources of the Selected Row |
| Inventory | `i` | Breakdown | Split the Count Into Its Groups, Then Open One Resource |
| Inventory | `r` | Refresh | Read the Inventory Again and Verify the Kernels |
| Projects | `Enter` | Open | Members, Routes and the Check |
| Projects | `o` | Open Directory | Check a Project by Path |
| Projects | `n` | New | Create an Empty Project |
| Projects | `d` | Delete | Delete a Project File, Keeping Its VMs, Policies and Other Files |
| Projects | `r` | Check | Check Again |
| Project | `p` | Use Project | Show This Project on Home |
| Project | `n` | New VM | Create a VM That Joins the Project |
| Project | `a` | Add VM | Add a Saved VM |
| Project | `c` | Connect | Let One Member Reach Another on a Port |
| Project | `x` | Disconnect | Stop One Member From Reaching Another |
| Project | `A` | Review Project Changes | Review the Changes That Make the Project Match the Policies, Then Accept Them |
| Project | `d` | Remove Member | Remove a Member, Keeping the VM and Its Policy |
| Project | `R` | Rename | Rename the Project |
| Project | `D` | Delete Project | Delete the Project File, Keeping Its VMs, Policies and Other Files |
| Attention | `Enter` | Open | Go to the Affected Resource |
| Attention | `i` | Affected VMs | VMs That Use the Selected Image |
| Attention | `f` | Show | All, Errors, Warnings or Unchecked (From an Earlier Read) |
| Attention | `r` | Recheck | Read the Inventory Again |
| Activity | `↑↓, PgUp/PgDn` | Select | Older and Newer Entries |
| Activity | `Enter` | Details | Time, Result, Target, Projects and Each Step of the Entry |
| Activity | `f` | Show | All, Problems, Actions, Changes or Messages |
| Activity | `End` | Latest | Follow the Newest Entry Again |
| Activity | `Enter (Details)` | Open in Machines | Show the VM of the Entry. Not Available if a Newer VM Has Its Name |
| Activity | `↑↓, PgUp/PgDn (Details)` | Scroll | A Long Entry. Its Result Stays in View |
<!-- end of keys -->

## Machines

The VM list shows each VM with its state, health, uptime, processor and memory use, protections (SECURITY) and image. Left and Right show **Active** (running and paused VMs), **All** or **Stopped** VMs. Under the list, the selected VM shows its vCPUs and memory, and how much memory and processor time it uses on the host.

Press `o` to log in to the selected VM over SSH in this terminal: **Open Terminal** on a running VM, **Start and Connect** on a stopped one. If the VM restarted or was replaced after the dashboard read the list, the login stops with an error. When the session ends, the dashboard comes back, and the VM keeps running.

Press `O` for a shell in a running VM without an SSH server, such as Workbench. The guest agent runs the shell, so the policy needs `network.host_exec`, and the image needs the guest agent of this version. The shell has the same user and rights as `scuro exec`. **Open Terminal** is for SSH only: if one of the two is not possible, the dashboard does not use the other one instead. [Run commands and copy files](running-vms.md#run-commands-and-copy-files) describes both.

Press `a` to see every action for the selected VM, with its key. Press `/` to filter the list by label, hostname, image, state or owner. Press `l` to see the console log, even for a stopped VM.

<!-- keys: Machines -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Show | `←→, [ ]` | Active, All, Stopped | Which Machines the List Shows (Active Is Running and Paused) |
| View | `Enter, i` | Details | Overview, Live View, Reach, Security, Resources and Logs |
| View | `w` | Live View | Use, Requests and Console Log of a Running VM While They Change |
| View | `a` | Actions | Menu of Everything That Fits the Selected VM |
| View | `l` | Console Log | Recent Console Output of a Running or Stopped VM |
| View | `/` | Filter | By Label, Hostname, Image, State or Owner (Esc Clears) |
| View | `f` | Forwards | Background Forwards on the Network Screen |
| Lifecycle | `b` | Start | Start a Stopped Saved VM |
| Lifecycle | `p` | Pause/Resume | Pause a Running VM or Resume a Paused VM |
| Lifecycle | `s` | Stop | Request Shutdown, Power Off if It Fails |
| Lifecycle | `S` | Force Stop | Power Off Immediately Without a Clean Shutdown |
| Lifecycle | `r` | Restart | Stop and Start Again (Asks First) |
| Lifecycle | `N` | Block/Restore Network | Block the Network of This VM, or Restore It |
| Lifecycle | `d` | Remove | Remove the Saved VM and Keep Its Storage |
| Connect | `o` | Open Terminal | Log In Over SSH in This Terminal. A Stopped VM Starts First |
| Connect | `O` | Open Shell | A Shell Through the Guest Agent, for a VM Without SSH |
| Manage | `n` | New | Create a VM. The Form Is Already Filled In |
| Manage | `c` | Clone | Same Image and Policy, New Empty Storage |
| Manage | `R` | Edit Label | Change the Label. The Hostname Stays |
| Manage | `P` | Apply Policy File | Choose a Policy File, Review the Changes, Then Apply |
| Manage | `v` | VM Rules | What This VM Can Do Now, in Access › VM Rules |
| Manage | `t` | Attest | Verify Measured Boot of a Running VM |
<!-- end of keys -->

To use a saved VM in more than one project, add it to each project on Home › Projects:
it stays one VM. Clone makes a separate VM with the same image and policy and empty
storage. [Projects](projects.md)

### Details

Press Enter or `i` to open the details of the selected VM. The details have six sections:

- **Overview**: four panels. STATUS shows the state, health, uptime, image and owner. SECURITY shows each protection now, next to what the policy asks for. RESOURCES and NETWORK show what the VM got and its network rules.
- **[Live View](#live-view)**: the resource use, network requests and console log of the VM, which update automatically.
- **Reach**: first an ACCESS summary, one row for each kind of access: Internet destinations, VM routes, incoming connections, host exec, storage and what a stop clears, credentials by name, what changes at the next start, and what is not known yet. An imported disk keeps changes after a stop unless its policy asks for a fresh copy each run. On Restart says No Change only when the saved and running policies are both known and the same. The summary does not say if the access is safe. A read-only web rule still sends data in request addresses and headers. Then the details: what the VM can reach (other VMs, internet destinations, host ports) and who can reach it, in plain words, with the connections that were recently blocked or failed.
- **Security**: each protection (secure channel, measured boot, end-to-end encryption, scratch encryption) as the VM reports it now, and the reason if it is off.
- **Resources**: vCPUs, memory, scratch disk, vault and GPU.
- **Logs**: the console log.

`<` and `>` show the previous or next VM in the same section, so you can compare two VMs.

<!-- keys: Machine Details -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| View | `←→, [ ]` | Sections | Overview, Live View, Reach, Security, Resources and Logs |
| View | `w` | Live View | Use, Requests and Console Log of a Running VM While They Change |
| View | `↑↓, j k` | Scroll | Scroll Any Detail Section or Console Logs |
| View | `PgUp/PgDn, Home/End` | Page | Scroll by Page or Jump to Top or Bottom |
| View | `<, >` | Switch VM | Previous or Next VM, Same Section |
| View | `End` | Latest | Newest Console Output (Logs) |
| Manage | `a` | Actions | Menu of Everything That Fits This VM |
| Reach | `A` | Net Activity | Open Network Activity Filtered to This VM |
| Connect | `o` | Open Terminal | Log In Over SSH in This Terminal. A Stopped VM Starts First |
| Connect | `O` | Open Shell | A Shell Through the Guest Agent, for a VM Without SSH |
| Lifecycle | `b` | Start | Start a Stopped Saved VM |
| Lifecycle | `p` | Pause/Resume | Pause a Running VM or Resume a Paused VM |
| Lifecycle | `s` | Stop | Request Shutdown, Power Off if It Fails |
| Lifecycle | `S` | Force Stop | Power Off Immediately Without a Clean Shutdown |
| Lifecycle | `r` | Restart | Stop and Start Again (Asks First) |
| Lifecycle | `N` | Block/Restore Network | Block the Network of This VM, or Restore It |
| Lifecycle | `d` | Remove | Remove the Saved VM and Keep Its Storage |
| Manage | `c` | Clone | Same Image and Policy, New Empty Storage |
| Manage | `R` | Edit Label | Change the Label. The Hostname Stays |
| Manage | `P` | Apply Policy File | Choose a Policy File, Review the Changes, Then Apply |
| Manage | `v` | VM Rules | What This VM Can Do Now, in Access › VM Rules |
| Manage | `t` | Attest | Verify Measured Boot (Security) |
<!-- end of keys -->

### Live View

Press `w` on a running VM to monitor it. Live View updates automatically, and it only displays information: it starts nothing in the VM and changes no policy, unless you select an action. The VM keeps running when you leave the page.

- The top rows show the state of the VM, its use of vCPUs, memory, scratch disk, vault and data budget, and whether its network is open or blocked. A narrow window shows fewer values. The line **● Live** below them means that the values are current. If the connection to the Scuro service is lost, this line changes to **Not Connected**. The last values stay on the screen while the dashboard tries to connect again.
- **BLOCKED REQUESTS** lists the connections that Scuro refused, with the newest first. **RECENT ACTIVITY** lists the allowed and the failed connections. If the window is too small for both lists, a single list with the title **NETWORK** shows all connections, with the blocked ones first.
- **DATA BUDGET** shows each data limit of the VM, how much of it is used, and when it resets. This part appears only if the policy sets a limit.
- **CONSOLE LOG** shows the console output since the VM started, and follows new lines. PgUp scrolls back, and the text then stays in place until you press End.

Press `L` to use the whole window for the network lists, which then also show the reason for each result. Press `L` again to use it for the console log, and once more to show both parts. `+` and `-` change how much space each part has. With a [terminal](#terminal-in-live-view) open, `L` first shows only the terminal.

Select a request with Up and Down. While a request is selected, the rows stay in place, and the title counts the new requests, for example **2 New**. Press Home to show the new requests, or Esc to end the selection and follow the list again.

Press Enter on a request to read an explanation of its result. If a site was blocked because the policy has no rule for it, **Allow Read-Only** can add one. The dashboard first shows the exact change of the policy and how long it applies, and asks for confirmation. Afterwards, run the request in the VM again, because Scuro does not repeat it.

When the VM stops, the last values stay on the screen. If the VM starts again, press Enter to monitor the new start.

#### Terminal in Live View

Press `O` for a shell through the guest agent, or `o` to log in over SSH. The terminal replaces the console log, and the requests and the resource use of the VM stay visible next to it. Both need the same permissions as on Machines: the shell needs a policy that lets this host run commands in the VM, and the login needs host access to SSH. If one of them is not possible, the dashboard states the reason.

While the title shows **Active**, all keys go to the VM, including Ctrl-C and Esc. Press Ctrl-] to use the keys of Live View again, such as `N` to block the network. The programs in the terminal continue. Press Tab, or click the terminal, to type in it again. To send Ctrl-] to the VM, press it twice. On a keyboard without a `]` key, press Ctrl-5 in most terminals.

The dashboard asks for confirmation before it pastes more than one line, because a shell can run each line as a command. This requires a terminal that supports bracketed paste, which all common terminals do.

The output of the VM cannot change the clipboard, the window title or the screen around the terminal. The terminal shows no images and no clickable links, and programs in it cannot use the mouse. If you need these, press `o` or `O` on Machines. The session then uses the whole window.

If you leave Live View or quit the dashboard, the terminal closes and its programs stop, so the dashboard asks for confirmation first. If the connection to the VM is lost, the last screen stays visible with a message. Scuro does not open the terminal again or restart its programs.

[VM status for other programs](running-vms.md#vm-status-for-other-programs) describes how another program can get the same information.

<!-- keys: Live View -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| View | `L` | Layout | Balanced, Terminal Only, Network Only or Console Log Only |
| View | `+, -` | Divider | More Room for the Left Side or for the Network |
| View | `←→, [ ]` | Sections | The Other Sections of This VM |
| View | `<, >` | Switch VM | Previous or Next VM |
| Network | `↑↓, j k` | Select | Select a Row. The List Stops and Counts New Rows |
| Network | `Enter` | Details | What the Result Means, and Allow Read-Only |
| Network | `Home` | Newest | Show the New Rows and Select the First |
| Network | `Esc` | Clear | End the Selection. Again: Leave Live View |
| Console Log | `PgUp/PgDn` | Scroll | Older and Newer Lines |
| Console Log | `End` | Latest | Follow the Newest Lines Again |
| Manage | `a` | Actions | Menu of Everything That Fits This VM |
| Terminal | `o` | Open Terminal | Log In Over SSH, in Place of the Console Log |
| Terminal | `O` | Open Shell | A Shell Through the Guest Agent, in Place of the Console Log |
| Terminal | `Ctrl-]` | Live View Keys | The Keys Act on Live View Again. Twice Sends Ctrl-] to the VM |
| Terminal | `Tab` | Use Terminal | The Keys Go to the Terminal Again |
| Terminal | `Shift-PgUp/PgDn` | Scroll | Older and Newer Lines While the Keys Go to the Terminal |
| Terminal | `x` | Close Terminal | Stop the Programs in It (Asks First) |
| Lifecycle | `b` | Start | Start a Stopped Saved VM |
| Lifecycle | `p` | Pause/Resume | Pause a Running VM or Resume a Paused VM |
| Lifecycle | `s` | Stop | Request Shutdown, Power Off if It Fails |
| Lifecycle | `S` | Force Stop | Power Off Immediately Without a Clean Shutdown |
| Lifecycle | `r` | Restart | Stop and Start Again (Asks First) |
| Lifecycle | `N` | Block/Restore Network | Block the Network of This VM, or Restore It |
| Lifecycle | `d` | Remove | Remove the Saved VM and Keep Its Storage |
<!-- end of keys -->

### New VM

Press `n` on Machines to make a new VM. The form is already filled in with the installed `debian` image, its saved policy, and a label and hostname that are not in use (Debian, then Debian 2 and so on). If the `debian` image is not installed, the form shows this, and you choose an image in **Image**. The label is the name you see, and you can change it here or later with `R`. Scuro makes the hostname from the label. Other VMs, the policy router and `scuro ssh` use the hostname. It does not change after you save the VM.

The settings are in groups: **Policy**, **Resources**, **Storage**, **Network**, **Access** and **Checks**. Each group line sums up its settings. Press Enter or Right on a group to open it, and Left to close it. Each change updates the policy of the new VM:

- **Image**: the installed image the VM boots. **Start From** then shows the policy named like the image, if there is one.
- **Start From**: a blank policy, or a saved policy to start from. A policy that names an image (`image.name`) fills in **Image** when no image is chosen yet. An image chosen on the form stays, and **Image** says that it replaces the policy's.
- **Project**: a project the VM joins, or none.
- **vCPUs**, **Memory**, **Vault** and **Scratch**: the resources of the VM.
- **Internet**, **Image Sources** and **Host SSH**: what the VM may reach, and whether this host may log in with SSH.
- **GPU**: a graphics card for the VM. The list has only [supported GPUs](gpu.md#supported-gpus).
- **Export File**: also save the policy as a file for later VMs.

**Settings** shows **Valid** when the settings make a valid policy, or what is missing.

Under the groups, the form says what stays after a stop. Then come the actions:

- **Create and Connect** (`c`): save the VM, start it, then log in over SSH in this terminal. When the session ends, the dashboard comes back to Machines, and the VM keeps running. If the policy gives this host no SSH port, or if no `ssh` client is installed, the form does not have this action and shows the reason. It comes first only when the policy opens port 22 or 2222 to this host. If the policy opens only another port, SSH possibly does not use it. **Create and Start** then comes first. It also comes first if the VM reuses a vault and this host has no SSH key in `~/.ssh`. The vault accepts only the keys from its first start, so a login from this host probably fails, although the VM and its vault work. Ctrl-C while the session waits cancels the login, and the VM continues to run. After a failed login, press `o` to try again.
- **Create and Start** (`y`): save the VM and start it, then show its console.
- **Save Stopped** (`s`): save the VM and do not start it.

If a capacity check (`p`) shows that the host does not have enough memory or storage, Create and Connect and Create and Start do not work. The message shows what is missing. Check again with `p`, or choose Save Stopped. After you change a setting, an earlier check has no effect.

The dashboard reads the policy named after the image when you open the form and again
when you act. It keeps your choices for vCPUs, Memory, Internet, Image Sources and Host SSH.

A policy in your home directory can have the same name as the installed policy of an image. If
your policy gives the new VM other settings than the installed one, the dashboard shows the
differences before it creates the VM. It does not list the sizes (vCPUs, memory, vault and
scratch). Choose **Cancel**, **Review Changes**, **Use Installed Policy** or **Use Personal
Policy**. **Review Changes** compares the files line by line. If one of the files changes
after that, the dashboard asks again.

Press `v` to review the complete policy. Press `p` to check memory, storage and boot inputs on this host. Esc leaves the form and saves nothing.

<!-- keys: New VM -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Settings | `↑↓` | Setting | Choose a Setting, a Group or the Actions |
| Settings | `Enter` | Change | Change the Setting, Open or Close a Group, or Run the Selected Action |
| Settings | `←→` | Open or Close | Open or Close a Group. On the Actions, Choose an Action |
| Settings | `v` | Review Policy | Open the Complete Policy |
| Settings | `p` | Capacity | Check Memory, Storage and Boot Files on This Host |
| Actions | `c` | Create and Connect | Create and Start the VM, Then Log In Over SSH in This Terminal |
| Actions | `y` | Create and Start | Save the VM and Start It |
| Actions | `s` | Save Stopped | Save the VM, Stopped, When the Settings Are Valid |
| Settings | `Esc` | Cancel | Leave Without Saving |
<!-- end of keys -->

## Network

The Network screen shows the connections that VMs can make and receive.

- **Routes** shows each connection between two VMs. A route needs a `routes` entry in the policy of the caller and a `listen` entry in the policy of the other VM. **Allowed** means both policies agree and both VMs run. **Waiting** means both policies agree and a VM does not run. **Blocked** means that the entry in one policy is missing, and the note shows which one. Press `n` to connect two VMs, or `x` to remove the rules of a route.
- **Host Access** shows the host ports and private address ranges that policies ask for, and whether the host firewall allows them.
- **Forwards** shows the ports of VMs that are open on this machine (`scuro forward`).
- **Peers** shows the other Scuro hosts that this host is paired with.
- **Interfaces** shows the network links of the host.
- **Network Activity** shows what your running VMs did with sites outside, newest first. Each row has one destination and one result: **Blocked**, **Failed** or **Allowed**. Routes between VMs and ports of this host show only when they were blocked or failed. Many blocked connections are expected. Press Enter to see what a result means for the policy of the VM. Scuro counts from the start of the VM or of the Scuro service, whichever is later, and does not save the counts.

When no rule names a site, its details can offer **Allow Read-Only**. The review shows the rule that the VM gets now and at the next start. Nothing changes until you choose it there. If the VM or its policy changed since the review, Scuro refuses the change. A read-only rule still sends the addresses and headers of requests to the site.

The tables show permissions. They do not test a connection.

<!-- keys: Network -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Routes | `Enter` | Details | Both Ends, the Port and Why the Route Is Open or Not |
| Routes | `x` | Remove Rule | Review What Each VM Loses, Then Remove the Rules of the Route |
| Routes | `n` | Connect | Choose Two VMs and a Port, Review, Then Allow the Route on Both |
| Routes | `f` | Show | All, Needs Review, Waiting, Remote or Host Forwards |
| Host Access | `a` | Allow in Firewall | Review Which VMs Request It, Then Allow the Port or Range |
| Host Access | `d` | Remove Allowance | Review Which VMs Lose Access, Then Remove the Firewall Rule |
| Forwards | `Enter` | Details | Local Address, VM Port and State |
| Forwards | `n` | New | Forward a VM Port to This Host |
| Forwards | `d` | Close | Close the Selected Forward |
| Peers, Interfaces | `Enter` | Details | The Selected Paired Host or Host Interface |
| Network Activity | `Enter` | Details | What the Result Means, With the VM's Rules and Route. A Site Without a Rule Can Get a Read-Only One |
| Network Activity | `f` | Show | Combine Filters: Blocked and Failed, One VM, or One Destination |
| Network Activity | `x` | Clear | Clear Active Network Activity Filters |
| Network Activity | `r` | Refresh | Read Again. Many Blocked Connections Are Expected |
<!-- end of keys -->

## Assets

The Assets screen shows what Scuro keeps on this host to build and boot VMs.

- **Images**: the installed images, who signed each one and which VMs use it. An image that can start shows **Ready**. Other images show why they cannot start, for example an unsigned image or an untrusted publisher.
- **Kernels**: the CPU and GPU guest kernels, and how many images boot each one.
- **Vaults**: the encrypted disks that keep the data of VMs. You can back up, verify, restore and upgrade a vault here. See [Storage](storage.md).
- **Disks**: the disks of VMs made from imported images. See [Importing](import.md).

A vault or disk without a VM shows **Retained**. It can hold data you want to keep, so the dashboard never suggests that you remove it. Before the dashboard removes a vault or disk, you must type the name of its VM.

<!-- keys: Assets -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Vaults | `Enter` | Details | Protection, Usage and Recorded Boot |
| Vaults | `g` | Recovery Keys | Generate a Private and a Public Recovery Key |
| Vaults | `b` | Back Up | Save a Stopped Encrypted Vault and Its Encrypted TPM Package |
| Vaults | `v` | Verify Backup | Check a Backup With the Private Recovery Key. No VM Starts |
| Vaults | `r` | Restore | Restore a Backup Under Its Original Name (No VM Starts) |
| Vaults | `u` | Upgrade | Let the Vault Open With the New Kernel, Image and Settings (Press Again to Confirm) |
| Vaults | `B` | Start Previous Boot Once | Start Once With the Kernel, Image and Settings From Before the Upgrade |
| Images | `r` | New VM | Open New VM With This Image |
| Images | `s` | Sign | Sign the Image With the Local Signing Key |
| Images | `p` | Review Unusable | Review, Then Remove, Every Image That Cannot Start |
| Images | `d` | Remove | Remove the Image |
| Vaults, Disks | `d` | Remove | Remove Permanently (Asks for the VM Name) |
<!-- end of keys -->

## Access

The Access screen shows what each VM can do, and the policy files.

- **VM Rules** lists each VM with its rules: **In Effect Now** for a running VM, **Saved for Next Start** for a stopped VM. Press `P` to apply a policy file to the VM, or `s` to save the rules of the VM as a new policy file.
- **Policy Files** lists the policy files you can use as templates, from the same directories as `scuro create -from`. Each file shows **Valid** or its problems. Press Enter to see the rules of a file in plain words. A file is not a VM: when you change a file, no VM changes.
- **Secrets** lists the credentials stored on this host for [credential swap](secrets.md): their names, types and the VMs that use them. The value of a secret is never shown. Press `n` to add a secret. The value does not show as you type it.
- **VM Protections**: each protection of each VM, and the last attestation (`t` on Machines). Green means that the protection is on. Yellow means that it is off, or that Scuro could not verify it.

To change more of what a VM may reach, apply a policy file to it: press `a` on a file or `P` on a VM. Choose the VM or the file, then read the review. The review shows each rule that the VM gets or loses, and whether the VM must restart. The VM gets a copy of the file with its own hostname. The file does not change. Press `y` to apply.

<!-- keys: Access -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| VM Rules | `Enter` | Details | The VM's Reach Details in Machines |
| VM Rules | `P` | Apply Policy File | Choose a Policy File, Review the Changes, Then Apply |
| VM Rules | `P` | Compare With File | Read-Only Mode: How a Policy File Differs From the VM's Policy |
| VM Rules | `s` | Save Policy As | Save the VM's Rules as a New Personal Policy File |
| VM Rules | `o` | Show Routes | The VM's Routes in Network |
| Policy Files | `Enter` | View File | Path, Hostname in the File and Rules in Plain Words |
| Policy Files | `a` | Apply to VM | Choose a VM, Review the Changes, Then Apply. The File Stays As It Is |
| Policy Files | `a` | Compare With VM | Read-Only Mode: How the File Differs From a VM's Policy |
| Policy Files | `n` | New File | File Name, Then Level of Internet Access |
| Policy Files | `e` | Edit File | Open the File in the Text Editor ($EDITOR). Changes No VM. A Read-Only File Offers a Personal Copy |
| Policy Files | `c` | Copy File | Save the Same Settings Under a New File Name |
| Policy Files | `r` | New VM | Open New VM With This File as Its Template |
| Policy Files | `PgUp/PgDn` | Scroll | Scroll an Open Policy or Secret |
| Secrets | `Enter` | Open | Details of the Selected Secret |
| Secrets | `n` | New Secret | General, API Key or Login |
| Secrets | `e` | Change Value | Replace the Stored Value |
| Secrets | `u` | Used By | The VMs Whose Policies Name the Open Secret |
| Secrets | `d` | Remove | Remove the Open Secret |
<!-- end of keys -->

## Host

The Host screen shows the host and its resources.

- **Overview**: the threads, memory and storage that no VM has reserved, host-wide allocated CPU and memory limits, and the processor, memory, graphics cards, drives and network links of the host. Press `r` to refresh.
- **GPUs**: each graphics card and its state. VMs cannot use a card that is **Unsupported**. Press `t` to give a card to the VMs, and `g` to give it back to the host. See [GPUs](gpu.md).
- **Drives**: the physical drives of the host.
- **Doctor** shows the `scuro doctor` groups Required, Image builds and Optional features, with a summary header and `f` to toggle warnings and errors only.
- **Controls**: block the network or pause the VMs in an emergency. Press `!` on any screen to open them.

On **Controls**, you can block the network of your VMs, or pause them, without stopping them. Choose one and press Enter to read what it does, then press `y` to do it. It applies to your own VMs. As root, you can choose the whole host instead. The header shows a block or a pause while it is active. See [Block the network or pause all VMs](running-vms.md#block-the-network-or-pause-all-vms).

<!-- keys: Host -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Overview | `↑↓, PgUp/PgDn` | Scroll | Scroll When the Panels Do Not Fit |
| Overview | `r` | Refresh | Read Host Hardware and VM Usage Again |
| GPUs | `t` | Take for VMs | Take the GPU From the Host for VMs. The Desktop Can Stop |
| GPUs | `g` | Give Back to Host | Return the GPU to the Host |
| Doctor | `f` | Show | Toggle Between All Checks and Warnings or Errors Only |
| Doctor | `r` | Refresh | Run the Host Checks Again |
| Controls | `Enter` | Review | Review the Selected Action Before Confirming |
| Controls | `Enter` | Change Scope | Whole Host Requires Root |
| Controls | `y` | Apply | Apply the Reviewed Action |
| Controls | `Other Key` | Cancel | Change Nothing |
<!-- end of keys -->

## Settings

Settings holds your preferences. A change applies at once.

| Setting | Values | Description |
| --- | --- | --- |
| Theme | **Scuro Dark**, Scuro Light, Terminal, or one of 10 other themes | the colors of the dashboard (falls back to Terminal on 16-color consoles) |
| Time Format | **24-Hour**, 12-Hour | how times of day are written |
| Startup Screen | Home, **Machines**, Network, Assets, Access, Host | the screen the dashboard opens on |
| Default Machine View | **Active**, All | the VMs the Machines screen shows first |
| Machine Sort Order | **As Listed**, Hostname, State, Uptime | the order of the Machines list |
| After VM Start | **Console Log**, List | what follows the start of a new VM |
| Refresh Interval | 1, **2**, 5, 10, 30 seconds | how often the lists are read again |
| Message Duration | 3, **6**, 12, 30 seconds | how long a result stays on the bottom line |
| Progress Spinner | **On**, Off | the moving symbol while something runs or loads |
| Mouse | **On**, Off | the mouse wheel and the left button |
| Read-Only Mode | **Off**, On | nothing can be changed except these settings |
| Read-Only After Inactivity | **Off**, 5, 15, 30, 60 minutes | read-only after this long without a key. Press `u` to continue |

Defaults are in bold. The dashboard keeps your choices in `~/.config/scuro/dashboard.json`. A theme draws the whole screen in its own colors, with enough contrast for each color. `NO_COLOR` turns colors off.

<!-- keys: Settings -->
| Where | Key | Action | What it does |
| --- | --- | --- | --- |
| Settings | `Enter` | Change | Choose a Value From the List |
| Settings | `u` | Resume Editing | End Read-Only After Inactivity |
<!-- end of keys -->

## Questions

The dashboard asks before it changes something. Press `y` to confirm. Press any other key to cancel. A review, such as **Review Policy Change**, is a list of choices instead: select one and press Enter. **Back** changes nothing. A red question is for an action that you cannot undo, such as removing a secret or forcing a VM to stop. To remove a vault or a disk, type the name of its VM.

## Read-only mode

`scuro dashboard -read-only`, or **Settings › Read-Only Mode**, shows everything and changes nothing. The header says READ ONLY, and the bottom row shows only the keys that work. Use it on a shared screen. It prevents mistakes, but it is not a protection against another user. The daemon always checks which user sends a request.

## Common tasks

**Start the Debian machine.** On Machines, press `n`. The form already has the `debian` image and policy. Press `c` (Create and Connect) to log in when it is ready, or `y` (Create and Start) to follow the console.

**Change what a VM may reach.** On Access › Policy Files, press `n` for a new file or `e` to edit one. Then press `a` and choose the VM. Read the review to its end, select **Apply Now** (**Save for Next Start** for a stopped VM) and press Enter.

**Find why a connection failed.** On Network › Network Activity, select the row and press Enter. The details show the rule that is missing, the limit that was reached or the route, if there is one. To monitor the requests while a program in the VM makes them, press `w` to open [Live View](#live-view) instead.

**See which policy allows a connection.** A route between two VMs needs a rule in the policy of each VM. On Access › VM Rules, select a VM: the rows under the list count what its own policy allows (outgoing and incoming routes, Internet, host access). Press `o` to see its routes in Network, or `P` to apply another policy file to it.

**Remove a route to a VM that is gone.** On Network › Routes, a route whose other end this account cannot read shows **Unavailable**. Select it and press `x`. Read what each VM loses, select **Remove Rule** and press Enter.

**Connect two VMs.** On Network › Routes, press `n`, choose the two VMs and the port, and read the review. Select **Connect** and press Enter. Both policies get the rule.

**Back up a vault.** Stop the VM. On Assets › Vaults, press `g` once to make a recovery key pair, then `b` to back up the vault and `v` to verify the backup.

**Give a GPU to a VM.** On Host › GPUs, press `t`. Then start a VM whose policy asks for a GPU. Press `g` to give the card back to the host when the VM stops.

**Stop all network traffic of your VMs now.** Press `!`, select **Block Networking** and press Enter. Read the question and press `y`.

## Security

- Each action is the same daemon request as the matching command, such as `scuro stop`. You can only change the VMs you own. The dashboard does not have more rights than the command line.
- Text that a VM can change, such as names and console output, is shown in the dashboard with `?` in place of control characters. The output of an SSH session, such as **Open Terminal**, goes to your terminal unchanged.
- The dashboard restores the terminal when you quit, when the SSH connection closes and on SIGTERM.

**Open Terminal** (`o`) and **Create and Connect** (`c`) start `scuro ssh` in your terminal.
Run `scuro cp` from a shell to copy files.
