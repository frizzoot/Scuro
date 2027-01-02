package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

// commandSpec is one command path in the command table. The table is the one
// place that lists Scuro's commands: `scuro help`, every `-h` screen without
// flags of its own, the usage a command prints when it is used wrongly, shell
// completion and the command list in docs/cli.md (checked by a test) all come
// from it.
type commandSpec struct {
	// path is the command as typed after scuro: "vault backup".
	path string
	// section places a top-level command in the overview. Plumbing and
	// Experimental commands are shown only by `scuro help -all`.
	section string
	// brief is the left column of the command's overview row (default: path),
	// and rows replaces that row with several. In about and in rows, %s
	// stands for the list of the command's actions.
	brief string
	rows  [][2]string
	about string
	// usage holds the synopsis lines, each without the "scuro " in front
	// (a line that starts with "sudo " keeps it whole). notes is prose that
	// follows the usage in help.
	usage string
	notes string
	// ownHelp: the command prints its own help, with its flags, for -h.
	ownHelp bool
	// Completion. Flags are written without their leading dash. A flag
	// followed by "=kind" consumes a value. Argument kinds can name a
	// resource, specify alternatives separated by "|", or use "word" for an
	// argument without suggestions. A kind prefixed with "..." repeats for
	// the remaining arguments.
	flags, args string
	// internal: a step that another command runs. Lists of actions and the
	// help of the parent command leave it out. `scuro help -all` has it under
	// Plumbing.
	internal bool
	// interspersed: the command reads its own options after the first argument,
	// so its arguments are not reordered. trailing: what follows the first
	// argument belongs to a program that runs in the VM, so it is not
	// reordered or read for options either.
	interspersed, trailing bool
}

// overviewSections is the order of `scuro help`, grouped like the
// dashboard's screens.
var overviewSections = []string{"Home", "Machines", "Network", "Assets", "Access", "Host", "Other"}

// moreSections are shown only by `scuro help -all`.
var moreSections = []string{"Experimental", "Plumbing"}

var commandTable = []commandSpec{
	{path: "project", section: "Home", brief: "project ACTION", about: "Group VMs and check their access rules"},
	{path: "project create", about: "Create an empty project", usage: "project create [-json] NAME", flags: "json", args: "word", interspersed: true},
	{path: "project add", about: "Add a saved VM and list the routes its policy opens", usage: "project add [-dry-run] [-base BASE] [-json] PROJECT VM", notes: "Use -dry-run to preview the change. Use -base with the base value from -dry-run -json to make only the change that you reviewed. Scuro refuses it if the project or a policy is different.", flags: "dry-run base=word json", args: "project|file vm", interspersed: true},
	{path: "project connect", about: "Allow FROM to connect to TO on a TCP port", usage: "project connect [-dry-run] [-base BASE] [-json] PROJECT FROM TO PORT", notes: "Adds an outgoing rule to FROM and a matching listener rule to TO. Records the route in the project. Running VMs use the new rules immediately. The service in TO must listen on PORT.\n\nUse -dry-run to preview the change. Use -base with the base value from -dry-run -json to make only the change that you reviewed. Scuro refuses it if the project or a policy is different.", flags: "dry-run base=word json", args: "project|file vm vm word", interspersed: true},
	{path: "project disconnect", about: "Remove a route from the project and member policies", usage: "project disconnect [-dry-run] [-base BASE] [-json] PROJECT FROM TO PORT", notes: "Removes the outgoing rule on FROM and the matching listener rule on TO. If one endpoint is outside the project, only the member's policy changes.\n\nUse -dry-run to preview the change. Use -base with the base value from -dry-run -json to make only the change that you reviewed. Scuro refuses it if the project or a policy is different.", flags: "dry-run base=word json", args: "project|file vm vm word", interspersed: true},
	{path: "project check", about: "Check that the policies allow exactly what the project lists", usage: "project check [-json] [PROJECT]", notes: "PROJECT is a project name, or a directory that holds scuro.json (default: the current directory). Exit 0 for pass, 1 for fail, or 2 for incomplete or invalid input.", flags: "json", args: "project|file", interspersed: true},
	{path: "project show", about: "List the members and routes of a project", usage: "project show [-json] [PROJECT]", flags: "json", args: "project|file", interspersed: true},
	{path: "project ls", about: "List the projects with their check results", usage: "project ls [-json]", flags: "json", interspersed: true},
	{path: "project accept", about: "Update the project record to match current access rules", usage: "project accept [-dry-run] [-base BASE] [-json] [PROJECT]", notes: "Review all changes with -dry-run first. This updates the routes and the host command permissions in the project file. The policies of the VMs do not change. A route that only one of its VMs allows is not added.\n\nUse -base with the base value from -dry-run -json to save only the changes that you reviewed.", flags: "dry-run base=word json", args: "project|file", interspersed: true},
	{path: "project remove", about: "Remove a member from the project and keep its VM", usage: "project remove [-y] [-dry-run] [-base BASE] [-json] PROJECT VM", notes: "The VM keeps its policy and existing network access. Use project disconnect first to revoke a route. Use -dry-run to review remaining access. Scuro asks for confirmation if access remains or cannot be checked. Use -y to skip confirmation. With -json, also pass -dry-run or -y.\n\nUse -base with the base value from -dry-run -json to remove the member only if the project and the remaining access are the same.", flags: "y dry-run base=word json", args: "project|file vm", interspersed: true},
	{path: "project delete", about: "Delete a personal project and keep its VMs", usage: "project delete [-y] [-dry-run] [-base BASE] [-json] PROJECT", notes: "Scuro removes scuro.json and deletes the project directory if it is empty. VMs, policies, network access, storage and other files are unchanged. Use -dry-run to preview the deletion. For a project outside your personal projects directory, remove its scuro.json file manually.\n\nUse -base with the base value from -dry-run -json to delete the project only if it is the same.", flags: "y dry-run base=word json", args: "project", interspersed: true},
	{path: "project rename", about: "Rename a project", usage: "project rename [-json] PROJECT NEW-NAME", flags: "json", args: "project|file word", interspersed: true},
	{path: "project init", about: "Make the policy files in this directory a project", usage: "project init [-dry-run] [FILE...]", notes: "Uses the policies subdirectory if present, or the JSON files in this directory. List files to choose some. Saves scuro.json here, listing the routes the policies open. Preview with -dry-run. Never replaces a project.", flags: "dry-run", args: "...file"},
	{path: "report", section: "Home", brief: "report [-summary]", about: "Show the host resources that this user can see", notes: "The inventory covers machines, network access, images, policies, guest kernels, secrets, storage and graphics cards. -summary prints counts only.", usage: "report [-summary] [-json]", ownHelp: true, flags: "summary json"},
	{path: "ps", section: "Machines", brief: "ps [-a] [-v]", about: "List VMs (-a adds stopped ones)", usage: "ps [-a] [-v] [-json]", ownHelp: true, flags: "a v json"},
	{path: "create", section: "Machines", brief: "create LABEL", about: "Save a new VM with a label", usage: "create [-dry-run] [-start | -connect] [-from POLICY] [-image IMAGE] [-hostname HOSTNAME] [-project PROJECT] [-json] LABEL\ncreate -start [-forget-on-stop] [-dry-run] [-from POLICY] [-image IMAGE] [-hostname HOSTNAME] [-json] LABEL\ncreate -start -reuse-vault|-reuse-disk -hostname HOSTNAME [-dry-run] [-from POLICY] [-image IMAGE] [-project PROJECT] [-json] LABEL", notes: "LABEL is the display name of the VM, such as \"Web Server\". Put it in quotes if it has spaces. Scuro makes the hostname from it, here web-server. If another VM has this hostname, Scuro adds -2, -3 and so on. -hostname sets the hostname, and the command fails if another VM has it. The hostname never changes: rename changes only the label.\n\nPOLICY is a name from the policy directories or a policy file (default debian). The new VM gets a copy of it. The image is -image IMAGE, then the image.name of the policy, then the image with the name of the policy. A policy file without image.name needs -image.\n\ncreate always makes a new VM. Use start to start a saved VM, and policy apply to change its settings. -project adds the new VM to a project. -dry-run shows its policy and the start plan, and changes nothing.\n\n-connect starts the new VM, waits for SSH and logs in. It first checks the SSH port, the ssh client and the terminal. It cannot write JSON. If the login fails, the VM continues to run.\n\nWith -forget-on-stop, Scuro deletes the definition when the VM stops. A vault or an imported disk stays. -reuse-vault and -reuse-disk use the vault or the imported disk of a removed VM that had the same hostname. This storage must exist.", ownHelp: true, flags: "from=policy image=image hostname=word project=project|file dry-run start connect forget-on-stop reuse-vault reuse-disk json", args: "word"},
	{path: "try", section: "Machines", brief: "try POLICY [-- COMMAND]", about: "Run a command or open SSH in a temporary VM", usage: "try [flags] POLICY [-- COMMAND [ARG...]]", notes: "Choose a saved policy or a policy file. Scuro uses -image IMAGE first, then image.name, then the saved policy name. A file without image.name requires -image. Omit -- COMMAND to open an SSH session.\n\nScuro copies -in paths to the guest home directory and -out paths back to -to DIR without overwriting files. After the trial, Scuro removes the VM and its trial storage unless you use -keep or an output copy fails.\n\nUse -wait for startup and -t for the command. Over SSH, -t ends the connection. The command may still run. If Scuro cannot verify the exit status, check the result before retrying.\n\nIn text mode a confirmed command failure returns its exit status. A successful command with a copy or cleanup failure returns 1. With -json, exit 0 means the Scuro steps succeeded. Check unconfirmed, timed_out and exit_code for the command result.", ownHelp: true, flags: "in=file out=word to=file image=image t=word wait=word keep json", args: "policy", interspersed: true},
	{path: "start", section: "Machines", brief: "start VM", about: "Start a saved VM. Use -dry-run to check resources and boot settings", usage: "start [-dry-run | -recover [-policy FILE]] [-instance ID] [-definition ID] [-json] VM", notes: "VM is a label or a hostname. @HOSTNAME names a VM by its hostname only.\n\nPass the definition ID from scuro ps -a -json to -definition to avoid starting a replacement VM. A VM that never ran has no instance ID, only a definition ID.", ownHelp: true, flags: "dry-run recover policy=file instance=word definition=word json", args: "stopped"},
	{path: "stop", section: "Machines", brief: "stop VM", about: "Request shutdown, then power off if shutdown fails", usage: "stop [-force] [-t SECONDS] [-instance ID] [-json] VM", ownHelp: true, flags: "force f t=word instance=word json", args: "live"},
	{path: "restart", section: "Machines", brief: "restart VM", about: "Stop a VM and start it again", usage: "restart [-force] [-t SECONDS] [-instance ID] [-json] VM", ownHelp: true, flags: "force f t=word instance=word json", args: "vm"},
	{path: "pause", section: "Machines", brief: "pause VM", about: "Pause a VM's CPUs", usage: "pause [-instance ID] [-json] VM", notes: "Use -instance to pause only the VM instance with this ID. -json prints the result as one JSON object.", flags: "instance=word json", args: "running"},
	{path: "resume", section: "Machines", brief: "resume VM", about: "Continue a paused VM", usage: "resume [-instance ID] [-json] VM", notes: "Use -instance to resume only the VM instance with this ID. -json prints the result as one JSON object.", flags: "instance=word json", args: "paused"},
	{path: "clone", section: "Machines", brief: "clone VM LABEL", about: "Create a VM with the same settings and fresh storage", usage: "clone [-image IMAGE] [-hostname HOSTNAME] [-project PROJECT] [-start] [-json] VM LABEL\nclone -dry-run [-definition ID] [-image IMAGE] [-hostname HOSTNAME] [-start] [-json] VM LABEL\nclone -definition ID -base BASE -hostname HOSTNAME [-image IMAGE] [-json] VM LABEL", notes: "The copy gets the label LABEL and a new hostname made from it, as for create. It gets no storage and joins no project unless -project names one. Public SSH keys that the VM accepts for login are copied.\n\n-dry-run shows the copy and saves nothing. Its result has a base. With -definition, -base and the same names, a clone is refused when the VM or the copy is no longer what the preview showed.", ownHelp: true, flags: "image=image hostname=word project=project|file definition=word base=word dry-run start json", args: "vm word"},
	{path: "rename", section: "Machines", brief: "rename VM LABEL", about: "Change a VM's display label and keep its hostname", usage: "rename [-definition ID] [-json] VM LABEL", notes: "Only the label changes, while the VM runs too. The hostname, the address HOSTNAME.scuro, the policy, storage and projects stay as they are.\n\nPass the definition ID from scuro ps -a -json to -definition to avoid changing the label of a replacement VM.", flags: "definition=word json", args: "vm word"},
	{path: "rm", section: "Machines", brief: "rm VM", about: "Remove a stopped VM and keep its vault or imported disk", usage: "rm [-y] [-dry-run] [-instance ID] [-definition ID] [-json] VM", notes: "Removes the saved VM definition and its policy. Scuro also removes the VM from personal projects it can update. Other VMs keep their rules.\n\nUse -dry-run to preview without removing anything. Exit 0 means that the VM can be removed. Exit 1 means that Scuro refuses it or cannot read the VM list. With -json, verdict, reason and unknown have the details. Pass the reviewed definition ID to -definition to avoid removing a replacement VM. Use -instance to check the VM's last boot.\n\nTo remove a VM with -json, also pass -y to skip confirmation.\n\nStop the VM first with scuro stop VM. Its vault or imported disk stays after scuro rm. Run scuro storage ls to review what remains. scuro vault rm and scuro disk rm delete that storage permanently.", flags: "y dry-run instance=word definition=word json", args: "stopped"},
	{path: "info", section: "Machines", brief: "info VM", about: "Show a VM's permissions and recent access denials", usage: "info [-json] VM", flags: "json", args: "vm"},
	{path: "logs", section: "Machines", brief: "logs VM", about: "Show the end of a VM's console", usage: "logs [-f [-stdin-cancel]] [-n LINES] [-instance ID] VM", notes: "-f continues with new text until the VM stops. Press Ctrl-C to end it earlier. -instance reads only the log of that start, and fails if the VM has started again. With -stdin-cancel, the command also ends when its standard input closes.", ownHelp: true, flags: "f n=word instance=word stdin-cancel", args: "vm"},
	{path: "console", section: "Machines", brief: "console VM", about: "Open the serial console of an imported VM", usage: "console [-raw] VM", notes: "Press Ctrl-] then q to disconnect and leave the VM running. You can also press Enter and type ~~. (two tildes and a period), which works over SSH too.\n\nThe VM controls what it prints, so Scuro removes escape sequences that act on the terminal, such as clipboard writes, title changes and reports. -raw passes the output on as the VM wrote it. Use it only for a VM that is trusted.", flags: "raw", args: "console-vm"},
	{path: "attest", section: "Machines", brief: "attest VM", about: "Verify a running VM's signed boot measurements", usage: "attest [-quote-only] [-json] VM", notes: "Asks the virtual TPM of a running VM to sign what the VM recorded at boot, then verifies the answer. The signature must come from the TPM key that the VM reported before its workload started. The answer must be fresh. The record must match the TPM. Then attest compares the recorded root file system and kernel with the signed image build that the VM started. When boot.kernel is set in the policy, it compares the kernel with the signed kernel of the host. If that comparison is not possible, because the build is unknown or a signature is not valid, attest fails. -quote-only skips the comparison.", ownHelp: true, flags: "quote-only json", args: "running"},
	{path: "ssh", section: "Machines", brief: "ssh VM [COMMAND]", about: "Log in to a VM or run a command over SSH", usage: "ssh [-port N] [-user USER] [-i KEYFILE] [-no-pin] [-no-wait] [-instance ID] VM [COMMAND...]\nssh -check [VM]\nssh -setup | -config [-user USER] [-i KEYFILE] [-no-pin]\nssh -setup -remove\nssh -forget NAME", notes: "The shell in the VM interprets COMMAND. Quotes of the local shell and -- do not keep arguments with spaces together. For separate arguments, use scuro exec VM -- PROGRAM ARG... when the VM's policy has host_exec.\n\nAn SSH session can send terminal control sequences. Scuro does not remove them.", ownHelp: true, flags: "port=word user=word i=file no-pin no-wait instance=word check setup config remove forget stdio pinned", args: "running", trailing: true},
	{path: "exec", section: "Machines", brief: "exec VM COMMAND", about: "Run a command in a VM through its agent", usage: "exec [-dir DIR] [-env KEY=VALUE]... [-t SECONDS] [-max-bytes N] [-no-stdin] [-json] [-instance ID] VM [--] COMMAND [ARG...]\nexec -tty [-dir DIR] [-env KEY=VALUE]... [-t SECONDS] [-instance ID] VM [[--] COMMAND [ARG...]]\nexec -check [-tty] [-wait SECONDS] [-json] [-instance ID] VM", ownHelp: true, flags: "dir=word env=word t=word max-bytes=word no-stdin tty check wait=word json instance=word", args: "agent-vm", trailing: true},
	{path: "cp", section: "Machines", brief: "cp SOURCE... DEST", about: "Copy files to or from a VM (write NAME:PATH)", notes: "Exactly one side must be a VM path: NAME:PATH, or USER@NAME:PATH for ssh.", usage: "cp [-r] [-v] [-transport agent|auto|ssh] [-port N] [-i KEYFILE] [-instance ID] [-json] [-stdin-cancel] [-max-mib N] SOURCE... DEST", ownHelp: true, flags: "r v transport=word port=word i=file instance=word json stdin-cancel max-mib=word", args: "...vm-path"},
	{path: "net", section: "Network", brief: "net activity VM", about: "Show which sites a VM reached and which were refused"},
	{path: "net activity", about: "Show the connections of a running VM to sites outside, by result", usage: "net activity [-instance ID] [-json] VM", notes: "Scuro keeps this list in memory only, while the VM runs. It is empty after a restart of the daemon. It has names and ports, but no URLs and no content. \"Opened\" counts connections. It does not show if the request of a program was successful.\n\nConnections to other VMs, to paired hosts and to host.scuro are not in the list.", ownHelp: true, flags: "instance=word json", args: "running"},
	{path: "forward", section: "Network", rows: [][2]string{{"forward VM PORT", "Reach a port in a VM from this machine"}, {"forward check", "Check whether this host can reach a port in a VM"}, {"forward ls | stop", "Show or stop background forwards"}}, usage: "forward [-d] VM PORT [-listen 127.0.0.1:N] [-key-file FILE] [-raw]\nforward check [-json] VM PORT\nforward ls [-json] | forward stop NAME PORT\nforward -stdio [-instance ID] NAME PORT", ownHelp: true, flags: "d listen=word key-file=file raw stdio", args: "running port", interspersed: true},
	{path: "forward check", about: "Check host access to a VM's TCP port without leaving a forward running", usage: "forward check [-json] VM PORT", flags: "json", args: "running port", interspersed: true},
	{path: "forward ls", about: "Show the background forwards", usage: "forward ls [-json]", flags: "json"},
	{path: "forward stop", about: "Stop a background forward", usage: "forward stop NAME PORT", args: "forward-name forward-port"},
	{path: "firewall", notes: "The installer prints the host ruleset with the flags below:\n\n  scuro firewall -router-uid N -vm-uids FIRST-LAST [flags]", section: "Network", rows: [][2]string{{"firewall ls", "List the host ports and ranges VMs may use"}, {"firewall ACTION", "%s"}}, ownHelp: true, flags: "router-uid=word vm-uids=word resolv-conf=file allow-internal=word allow-host-ports=word saved=file peers-dir=file settings-out=file"},
	{path: "firewall ls", about: "List the host ports and private ranges VMs may use", usage: "firewall ls [-json]", flags: "json"},
	{path: "firewall allow-host-port", about: "Let VMs with a host_services entry reach these ports on this host", usage: "firewall allow-host-port PORT...", args: "...word"},
	{path: "firewall deny-host-port", about: "Close these host ports to VMs again", usage: "firewall deny-host-port PORT...", args: "...word"},
	{path: "firewall allow-internal", about: "Let VMs with an internal egress rule reach these private ranges", usage: "firewall allow-internal RANGE...", args: "...word"},
	{path: "firewall deny-internal", about: "Close these private ranges to VMs again", usage: "firewall deny-internal RANGE...", args: "...word"},
	{path: "firewall refresh", about: "Reload the host firewall after a change (run by a systemd path unit)", usage: "firewall refresh"},
	{path: "image", section: "Assets", brief: "image ACTION", about: "%s"},
	{path: "image ls", about: "List installed images", usage: "image ls [-json]", flags: "json"},
	{path: "image check", about: "Verify one installed image", usage: "image check [-json] [-export-key FILE] NAME", flags: "json export-key=file", args: "image"},
	{path: "image sign", about: "Sign installed images, a built image or a data volume with the local key", notes: "Without -dir, sign installed images with a new release number. -all signs every installed image whose release is none. -preserve-manifest signs the present manifest again without a change. -y does not ask first.\n\nWith -dir, sign a built image directory: the kernel's SHA-256 and a release number go into DIR/manifest.json and the signature into DIR/manifest.sig. The release is one above the newest release of NAME already signed, installed or used on this host, so rollback protection accepts it and refuses older builds.\n\nWith -volume, sign a data volume directory's DIR/manifest.json (images/build-volume.sh runs this). The signature is bound to NAME.\n\n-key defaults to ~/.config/scuro/image-signing.key.", usage: "image sign [-y] [-key FILE] [-preserve-manifest] NAME... | -all\nimage sign [-key FILE] [-release N] -name NAME -dir DIR\nimage sign -volume [-key FILE] -name NAME -dir DIR", flags: "all y key=file name=word preserve-manifest release=word dir=file volume images=file min-release=file", args: "...image"},
	{path: "image keygen", about: "Make an image signing key pair (default ~/.config/scuro)", usage: "image keygen [-dir DIR]", flags: "dir=file"},
	{path: "image key-status", about: "Check the local signing key and host trust for an image", usage: "image key-status -name IMAGE [-json]", flags: "name=image json"},
	{path: "image trust-local", about: "Review and trust your signing key for specific names on this host", usage: "image trust-local -scope SPEC [-scope SPEC...] [-key PUBFILE] [-dry-run | -check]", notes: "Use an exact image name or a quoted prefix such as 'local-*'. Give -scope once per name. The public file must match your default private key. Run as your regular user. Only installation uses sudo, after confirmation.", flags: "scope=word key=file dry-run check"},
	{path: "image replace-key", about: "Replace your signing key, and sign the images of this host with the new key", usage: "image replace-key [-dry-run] [-old KEY-ID]", notes: "Use this command when your private key is lost, or when it may have leaked and another person may have a copy. It makes a new key and signs the images, the older builds that vaults need, and the volumes with it. This host then no longer trusts the old key. The images, their release numbers and the vaults do not change. -dry-run lists what the old key signed, and changes nothing.\n\nUse -old when the key to replace is not your current signing key. Your current key then replaces it.\n\nRun the command as your regular user. After the confirmation, it uses sudo to change the host. If it stops before it is complete, run it again.", flags: "dry-run old=word"},
	{path: "image recipe", about: "Show or delete the saved recipe of an image that you built here", usage: "image recipe show|forget NAME"},
	{path: "image recipe show", about: "Show the saved recipe of an image that you built here", usage: "image recipe show [-json] NAME", notes: "Scuro saves a recipe when the isolated builder installs an image. It always does this for its own images, such as Workbench. For an image of your own, use scuro build -remember. The recipe contains the Debian release, the archive date, all packages, the workload and the kernel. It contains no credentials and no files of this host.", flags: "json", args: "image"},
	{path: "image recipe forget", about: "Delete the saved recipe of an image", usage: "image recipe forget NAME", notes: "The image and its VMs do not change. Without the recipe, scuro upgrade can build the image again only if Scuro has a recipe with the same name.", args: "image"},
	{path: "image update", about: "Review and install a newer signed release from another Scuro host", usage: "image update [-dry-run | -y] USER@HOST IMAGE", flags: "dry-run y", args: "word image"},
	{path: "image pull", about: "Copy a signed image from another Scuro host over ssh (default debian)", usage: "image pull USER@HOST [IMAGE]", args: "word word"},
	{path: "image rm", about: "Remove images that no VM uses and that no other user signed", usage: "image rm [-y] NAME...\nimage rm [-y] -manifest DIGEST NAME", notes: "-manifest removes only the build with this manifest digest. scuro image ls -json gives it as manifest.", flags: "y yes manifest=word", args: "...image", interspersed: true},
	{path: "image prune", about: "Remove images that cannot start: unsigned images and images older than the newest", usage: "image prune [-y | -dry-run [-json]]", flags: "y yes dry-run json"},
	{path: "image recover", about: "Delete the files of interrupted image installations (sudo)", usage: "image recover [-y] [-json] [IMAGE]", flags: "y json", args: "image"},
	{path: "image reconcile", about: "Finish interrupted updates and record installed releases (sudo)", usage: "image reconcile [-y] [-json] IMAGE", flags: "y json", args: "image"},
	{path: "build", section: "Assets", brief: "build [NAME]", about: "Build, sign and install a guest image", usage: "build [flags] [NAME]", ownHelp: true, flags: "spec=file name=word kernel=cpu|gpu|file backend=builder|mkosi compress=none|lz4|zstd release=word snapshot=word nvidia=word workload=file login=word " +
		"no-install download-only unpinned i y save dry-run json list root=file key=file policy-from=file no-policy vcpus=word memory=word scratch=word " +
		"insecure-plain-scratch insecure-no-tpm require-tpm package=word repo=word file=local-source tree=local-source gpu-card=gpu-address gpu-device=gpu-address " +
		"allow-read=word allow-full=word route=vm-route listen=word volume=volume",
		args: "build-spec", interspersed: true},
	{path: "import", section: "Assets", brief: "import DISK", about: "Import an existing VM as a signed image", usage: "import [flags] DISK\nimport [flags] -libvirt DOMAIN.xml [DISK]\nimport [flags] -qemu 'qemu-system-x86_64 -m 4G -drive file=disk.qcow2 ...' [DISK]\nimport [flags] -qemu-file FILE [DISK]", notes: "Imports a VM that already exists, from a raw or qcow2 disk, a libvirt domain description (virsh dumpxml NAME) or a QEMU command line. A vmdk, vhdx or vdi disk works when qemu-img is installed. Scuro refuses a disk that refers to other files, such as a backing file. Scuro hashes the disk, signs it with the local key and installs it as an image. It also writes a policy for the image. The disk file does not change.", ownHelp: true, flags: "name=word vcpus=word memory=word firmware=bios|uefi bus=virtio|sata|nvme format=raw|qcow2 libvirt=file qemu=word qemu-file=file policy-out=file no-policy stage=file key=file y gpu=gpu-address", args: "file"},
	{path: "import-oci", section: "Assets", brief: "import-oci FILE", about: "Import a saved container image as a Scuro VM image", usage: "import-oci [flags] FILE", notes: "Turns a container image saved as a file into a signed Scuro image. Make the file with docker save IMAGE -o image.tar, with podman save, or with skopeo copy ... oci-archive:image.tar. Scuro removes setuid and setgid bits. Scuro can check that a file did not change, but not that it is safe. The program runs without privileges and without a network card. It reaches the network only as the policy allows.", ownHelp: true, flags: "name=word kernel=cpu|gpu|file vcpus=word memory=word scratch=word no-install no-policy replace-policy y root=file key=file writable=word", args: "file"},
	{path: "agent", section: "Assets", brief: "agent ACTION", about: "Add the agent to an imported image: %s", notes: "The agent gives an imported VM network access under policy, the secure channel, ssh, cp, forward, health and a clean stop. With NAME, Scuro copies the disk of the imported image, adds the agent to the copy, signs the result with the local key and installs it as a new release. The original disk does not change. With -root DIR, the VM's root file system is already mounted at DIR."},
	{path: "agent install", about: "Add the Scuro agent to an imported image", usage: "agent install [flags] NAME\nagent install -root DIR [-agent FILE] [-init NAME] [-config FILE] [-dry-run]", ownHelp: true, flags: "agent=file init=systemd|openrc|runit|sysv|none stage=file policy=file key=file y root=file config=file dry-run", args: "imported-image"},
	{path: "agent remove", about: "Remove the Scuro agent from an imported image", usage: "agent remove [flags] NAME\nagent remove -root DIR [-dry-run]", ownHelp: true, flags: "stage=file policy=file key=file y root=file dry-run", args: "imported-image"},
	{path: "agent status", about: "Show whether a mounted root file system has the agent", usage: "agent status -root DIR", flags: "root=file"},
	{path: "agent edit-disk", internal: true, about: "Change a disk copy in place (run by agent install)", usage: "agent edit-disk install|remove FILE [-agent FILE] [-init NAME]"},
	{path: "agent edit-disk install", about: "Add the agent to a disk copy (run by agent install)", usage: "agent edit-disk install FILE [-agent FILE] [-init NAME]", flags: "agent=file init=systemd|openrc|runit|sysv|none", args: "file", interspersed: true},
	{path: "agent edit-disk remove", about: "Remove the agent from a disk copy (run by agent remove)", usage: "agent edit-disk remove FILE", args: "file"},
	{path: "kernel", section: "Assets", brief: "kernel ACTION", about: "%s", notes: "ls only reads files. verify reads a bundle from a file or from stdin. install -dry-run shows release limits and image rebuilds. It does not change the selection and does not need sudo. install keeps earlier kernels, and refuses a release older than the lowest allowed one.\n\nbuild signs with the kernel key in ~/.config/scuro/kernel-signing.key (made on first use) and writes ~/scuro-kernel/scuro-kernel-KIND.tar.\n\nAn image keeps its own kernel until you build it again.", flags: "json details"},
	{path: "kernel ls", about: "List the selected kernels, their trust and the images that use older kernels. -details adds publisher IDs, hashes and paths", usage: "kernel ls [-json] [-details]", flags: "json details"},
	{path: "kernel check", about: "Compare the kernels of this host with the current long-term kernels on kernel.org", usage: "kernel check"},
	{path: "kernel verify", about: "Check a release bundle (a file or stdin) against the trusted kernel keys", usage: "kernel verify [-json] [-installed] [-details] cpu|gpu [BUNDLE.tar]", flags: "store=file keys=file json installed details", args: "cpu|gpu file"},
	{path: "kernel install", about: "Select a verified kernel release. -dry-run previews it without sudo", usage: "kernel install -dry-run [-json] cpu|gpu BUNDLE.tar\nsudo scuro kernel install [-json] cpu|gpu BUNDLE.tar", flags: "store=file keys=file json dry-run details", args: "cpu|gpu file"},
	{path: "kernel pack", about: "Make a signed kernel bundle from a reviewed build", usage: "kernel pack -key FILE -release N [-module-cert FILE] cpu|gpu KERNEL CONFIG > BUNDLE.tar", flags: "key=file release=word module-cert=file", args: "cpu|gpu file file"},
	{path: "kernel refresh-signature", about: "Sign a reviewed kernel build again with an existing key", usage: "kernel refresh-signature -key FILE cpu|gpu REVIEWED_DIR", flags: "key=file", args: "file"},
	{path: "kernel build", about: "Build a kernel from kernel.org source and sign it with the local kernel key. -install also trusts that key on this host and selects the kernel (sudo)", usage: "kernel build [-install] cpu|gpu [VERSION]", flags: "install", args: "cpu|gpu word"},
	{path: "storage", section: "Assets", brief: "storage ls", about: "List vaults and the disks of imported VMs together"},
	{path: "storage ls", about: "List the vaults and the disks of imported VMs", usage: "storage ls [-json]", flags: "json"},
	{path: "vault", section: "Assets", brief: "vault ACTION", about: "%s"},
	{path: "vault create", about: "Create a new encrypted vault in a custom storage directory (sudo)", usage: "vault create [-dry-run] [-mount PATH] -size MIB [-owner UID] NAME DIRECTORY", flags: "dry-run mount=file size=word owner=word", args: "word file"},
	{path: "vault move", about: "Move a stopped encrypted vault to DIRECTORY/NAME or back to default storage (sudo)", usage: "vault move [-dry-run] [-mount PATH] NAME DIRECTORY|default", flags: "dry-run mount=file", args: "idle-vault file"},
	{path: "vault ls", about: "List the persistent vaults (policy resources.vault_mib)", usage: "vault ls [-json]", flags: "json"},
	{path: "vault show", about: "Show a vault's protection, usage and recorded boot requirements", usage: "vault show NAME", args: "vault"},
	{path: "vault keygen", about: "Write a private and a public recovery key to a new private directory", usage: "vault keygen -dir NEW_DIR", flags: "dir=file"},
	{path: "vault backup", about: "Save a stopped, encrypted vault to a new backup file. -with-image also saves the image build of the vault, as FILE.image", usage: "vault backup -recipient-file FILE -o FILE [-with-image] [-id VAULT_ID] [-json] NAME", flags: "recipient-file=file o=file with-image id=word json", args: "idle-vault"},
	{path: "vault verify", about: "Check a backup's checksums and encrypted key package", usage: "vault verify -identity FILE BACKUP", flags: "identity=file", args: "file"},
	{path: "vault restore", about: "Restore a backup as a new vault. An existing vault stays unchanged", usage: "vault restore -identity FILE [-image IMAGE_FILE] NAME BACKUP\nvault restore -identity FILE -json NAME BACKUP", flags: "identity=file image=file json", args: "word file"},
	{path: "vault image", about: "Install the image build that a restored vault needs", usage: "vault image NAME IMAGE_FILE", args: "vault file"},
	{path: "vault upgrade", about: "Let the vault of a stopped VM open with its new kernel, image and settings", notes: "An encrypted vault opens only with the kernel, image and settings that it was set up with. This command lets the vault of the stopped VM NAME open with the selected kernel, the installed image and the saved policy. With -policy FILE, this file becomes the policy of the VM. The data in the vault stays the same. -y does not ask first.", usage: "vault upgrade [-policy FILE] [-y] NAME", flags: "policy=file y", args: "idle-vault"},
	{path: "vault recover-boot", about: "Test the original boot and restore a missing vault boot record", usage: "vault recover-boot [-policy FILE] [-image IMAGE] [-kernel-sha256 HASH] NAME", flags: "policy=file image=image kernel-sha256=word", args: "stopped"},
	{path: "vault rm", about: "Remove a vault and its key permanently. The VM must be stopped", usage: "vault rm [-y] [-id ID] NAME", flags: "y id=word", args: "idle-vault"},
	{path: "disk", section: "Assets", brief: "disk ACTION", about: "%s (disks of imported VMs)", notes: "-y skips the confirmation, for scripts."},
	{path: "disk ls", about: "List the disks of VMs started from imported images", usage: "disk ls [-json]", flags: "json"},
	{path: "disk rm", about: "Remove the disk of a VM permanently. The VM must be stopped. Its next start copies the image again", usage: "disk rm [-y] [-id ID] NAME", notes: "Use -id to remove only the disk with this ID, as scuro disk ls -json reports it. A disk from an earlier Scuro version has no ID.", flags: "y yes id=word", args: "idle-disk"},
	{path: "policy", section: "Access", brief: "policy ACTION", about: "%s"},
	{path: "policy check", about: "Check policy files", usage: "policy check [-json] FILE...", flags: "json", args: "...file", interspersed: true},
	{path: "policy routes", about: "Check that the routes between policy files agree at both ends", usage: "policy routes [-json] [VM=]FILE...", notes: "This check reads the files only. No VM needs to exist, and no connection is made. Each file is checked as the VM it names. To check a file as another VM, write VM=FILE. A blocked route shows the smallest change, in the file that needs it. The exit status is 1 when a route is blocked.", flags: "json", args: "...file", interspersed: true},
	{path: "policy show", about: "Show what a policy allows, in plain words", usage: "policy show [-json] POLICY|@HOSTNAME", notes: "POLICY is a policy name from the policy directories, or a policy file. @HOSTNAME shows the active policy of a running VM or the saved policy of a stopped VM. You must manage the VM.", flags: "json", args: "policy|file"},
	{path: "policy new", about: "Write a new policy file", usage: "policy new [flags] NAME", ownHelp: true, flags: "network=none|web-read|web-full|debian allow-read=word allow-full=word vcpus=word memory=word scratch=word image=image o=file", args: "word", interspersed: true},
	{path: "policy save", about: "Export a VM's current policy to a new file", usage: "policy save [-json] VM FILE", notes: "Exports the active policy for a running VM or the saved policy for a stopped VM. FILE must be new. The image.name field identifies the image. Keep both the policy file and the image for a restore on another host. A vault backup contains neither.", flags: "json", args: "vm file", interspersed: true},
	{path: "policy apply", about: "Replace a running VM's network rules, or a saved VM's policy", usage: "policy apply [-dry-run] [-y] [-base BASE] [-json] VM POLICY\npolicy apply -allow-read HOST:PORT [-instance ID] [-dry-run] [-y] [-base BASE] [-json] VM", notes: "Select a VM by label, hostname or @HOSTNAME. Supply a policy name or file. Scuro keeps the VM's hostname and leaves the source file unchanged.\n\nUse -dry-run to preview the changes. Scuro asks before granting additional access. Use -y for an approved change in a script. If the VM or policy changes after the preview, review it again.\n\nUse -base with the base value from -dry-run -json to apply only the change that you reviewed. Scuro refuses the change if the VM, its policy or the policy file is different. -base does not answer the question about additional access.\n\nWith -allow-read, Scuro adds one rule instead of a policy: read-only access to one site. It adds the rule to the active policy and to the policy for the next start. Other differences between these two policies stay. It refuses a site that has full access or a stored secret. Scuro does not look up the name.\n\nIf the rules take effect but cannot be saved, Scuro exits with 1. A restart will restore the previously saved rules.", flags: "dry-run y base=word json allow-read=word instance=word", args: "vm policy|file", interspersed: true},
	{path: "secret", section: "Access", brief: "secret ACTION", about: "Host-held credentials for VMs: %s"},
	{path: "secret set", about: "Store a credential on this host for a network.secrets rule of a VM. Scuro reads the value from the terminal (hidden) or from stdin, never from the command line. -type picks general, api_key or login. -json FILE reads a JSON record, and - reads stdin", usage: "secret set NAME [-type general|api_key|login] [-file FILE] [-if-revision N]\nsecret set NAME -json FILE [-if-revision N]", flags: "type=general|api_key|login file=file if-revision=word json=file", args: "secret", interspersed: true},
	{path: "secret ls", about: "List the secrets with their types and saved versions (values are never shown)", usage: "secret ls [-json]", flags: "json"},
	{path: "secret rm", about: "Remove a secret", usage: "secret rm [-y] NAME", flags: "y", args: "secret"},
	{path: "secret reset", about: "Permanently remove all secrets and create a new store (root only). Use only if you cannot recover the locked store", usage: "secret reset [-y]", flags: "y"},
	{path: "user", section: "Access", brief: "user ACTION", about: "Manage which users of the host can use Scuro", notes: "Changes apply to new CLI connections. No restart or new install is necessary. Root can always run scuro.", flags: "json"},
	{path: "user ls", about: "List the users who may run scuro", usage: "user ls [-json]", flags: "json"},
	{path: "user add", about: "Let these users run scuro (a name or a UID)", usage: "sudo scuro user add USER...", args: "...word"},
	{path: "user rm", about: "Deny new Scuro CLI connections for these users. Their VMs, vaults and disks stay", usage: "sudo scuro user rm USER...", args: "...word"},
	{path: "user init", about: "Start the access list with these users when it does not exist yet (run by the installer)", usage: "sudo scuro user init UID...", args: "...word"},
	{path: "doctor", section: "Host", about: "Check that this host can run Scuro", notes: "Checks KVM, cgroup v2, vsock, the programs that the services run (QEMU, nftables), and that only root can change their directories. It changes nothing and does not need root. It shows the packages to install on apt, dnf and pacman systems. Exit status 1 means that a requirement of Scuro is missing.", usage: "doctor [-json] [-peers]", ownHelp: true, flags: "json peers"},
	{path: "upgrade", section: "Host", about: "Upgrade the guest kernels, images, GPU driver and VMs that are older than this Scuro", notes: "Lists each component with its installed and available version, asks once, and upgrades the components in the correct order. A signed kernel or image from the Scuro package is installed. Without one, it is built on this host. Kernels and images from other publishers are only listed. Scuro itself is upgraded with its package or installer.\n\nWith -image, only that image changes. An image from the isolated builder is built again with the same packages, and with the current kernel and guest agent. -update-packages takes the packages from the newer archive of this Scuro. A build file in a Scuro directory replaces the recipe of such an image only if -root names the directory. -review needs the digest that -check -json printed. The build then starts only if nothing has changed since that check.\n\nWithout -restart, running VMs keep their kernel and image. A stopped VM uses the new ones when it starts next. Its encrypted vault opens only with the old ones, so scuro upgrade also upgrades the vault. To back up these vaults first, give -backup-dir and -recipient-file. To continue without a backup, give -no-backup.\n\nWith -check, nothing changes. Exit status 0 means that no component is out of date and 3 that a component is out of date. With -image, exit status 1 means that the image cannot be compared. If an upgrade stops, run the same command again: it continues with the rest.", usage: "upgrade -check [-json] [-offline] [-only COMPONENT] [-restart]\nupgrade [-only COMPONENT] [-restart] [-backup-dir DIR -recipient-file FILE | -no-backup] [-y]\nupgrade [-check [-json]] [-update-packages] [-review DIGEST] [-y] -image IMAGE", ownHelp: true, flags: "check json offline only=kernel|images|gpu|machines image=image update-packages review=word restart root=file backup-dir=file recipient-file=file no-backup y"},
	{path: "gpu", section: "Host", brief: "gpu ACTION", about: "%s"},
	{path: "gpu ls", about: "List the graphics cards and who has each one", usage: "gpu ls"},
	{path: "gpu setup", about: "Build the GPU kernel, NVIDIA's modules and driver volume, and write the debian-gpu policy", flags: "driver=word keep-kernel rebuild-kernel y", notes: "Needs an NVIDIA GPU of the Turing generation (GTX 16, RTX 20) or newer in this host. Runs as the normal user and asks for sudo to select the kernel and install the driver volume. -driver selects another NVIDIA driver version.\n\nThe command does not build the GPU kernel again if no newer release exists and the options are the same. -keep-kernel always uses the present kernel, and -rebuild-kernel always builds a new one. Run the command again after an update of the GPU kernel, because the driver modules are signed with the key of this kernel. It does not change an existing ~/.config/scuro/policies/debian-gpu.json.", usage: "gpu setup [-driver VERSION] [-keep-kernel | -rebuild-kernel] [-y]", ownHelp: true},
	{path: "gpu take", about: "Take a card from the host for VMs (can stop the desktop)", usage: "gpu take [-y] [CARD]", flags: "y", args: "gpu-address"},
	{path: "gpu keep", about: "Cancel the automatic return of a GPU assigned with gpu take", usage: "gpu keep"},
	{path: "gpu give", about: "Return a GPU to the host so its driver can use it again", usage: "gpu give [CARD]", args: "gpu-address"},
	{path: "gpu reserve", about: "Reserve a GPU for Scuro VMs across host reboots", usage: "gpu reserve [-y] CARD", flags: "y", args: "gpu-address"},
	{path: "gpu unreserve", about: "End the reservation of a card for VMs across reboots", usage: "gpu unreserve CARD", args: "gpu-address"},
	{path: "gpu preflight", about: "Check whether PCI devices can be passed through safely", usage: "gpu preflight ADDRESS...", args: "...gpu-address"},
	{path: "limits", section: "Host", brief: "limits ACTION", about: "Limit the vCPUs and memory of all VMs together: %s", notes: "The limits count what the policies of all running and paused VMs give to their guests. A start that goes over a limit is refused. A change never stops a VM and needs no restart. QEMU uses about 256 MiB more for each VM, so leave room for it. Without a limit, Scuro only checks that the host has enough free memory."},
	{path: "limits show", about: "Show the limits and what the VMs have now", usage: "limits show [-json]", flags: "json"},
	{path: "limits set", about: "Set one limit or both", usage: "limits set [-vcpus N] [-memory-mib N]", ownHelp: true, flags: "vcpus=word memory-mib=word"},
	{path: "limits clear", about: "Remove the limits", usage: "limits clear"},
	{path: "control", section: "Host", brief: "control ACTION", about: "Block networking or pause the VMs: %s", notes: "Controls apply to the VMs of the caller. With the name of a VM, control network applies only to that VM, until the network is restored or the VM stops. scuro ssh, scuro exec and scuro cp continue to work. Without a name, the block also stops these commands. -all applies them to the whole host (root only). -y skips the confirmation. A change with -json needs -y. VMs can still be inspected and stopped. A pause keeps memory and disks. Paused VMs still use RAM. A pause is not a backup, and it does not stop GPU work that was already sent."},
	{path: "control status", about: "Show if the network of the VMs is blocked and if the VMs are paused", usage: "control status [-all] [-json]", flags: "all json"},
	{path: "control network", about: "Block or restore the network of the VMs", usage: "control network block|restore [-all] [-y] [-json]\ncontrol network block|restore [-instance ID] [-y] [-json] VM"},
	{path: "control network block", about: "Block the network of the VMs", usage: "control network block [-all] [-y] [-json]\ncontrol network block [-instance ID] [-y] [-json] VM", flags: "all y json instance=word", args: "running"},
	{path: "control network restore", about: "Restore the network of the VMs", usage: "control network restore [-all] [-y] [-json]\ncontrol network restore [-instance ID] [-y] [-json] VM", flags: "all y json instance=word", args: "running"},
	{path: "control vms", about: "Pause or resume VM CPUs. A pause also blocks workload traffic", usage: "control vms pause|resume [-all] [-y] [-json]"},
	{path: "control vms pause", about: "Pause VM CPUs and block workload traffic", usage: "control vms pause [-all] [-y] [-json]", flags: "all y json"},
	{path: "control vms resume", about: "Resume paused VMs", usage: "control vms resume [-all] [-y] [-json]", flags: "all y json"},
	{path: "dashboard", section: "Other", about: "Manage Scuro in a full-screen terminal view", usage: "dashboard [-read-only] [-interval SECONDS]", ownHelp: true, flags: "read-only interval=word"},
	{path: "mcp", section: "Other", about: "Connect an AI client to Scuro over MCP", notes: "An AI client starts this Model Context Protocol server over standard input and output. It opens no network port. By default the client can inspect VMs, images, guest kernels and access rules. It can also run host checks.\n\nWith -allow-run the client can create VMs from saved policies, run commands, stop VMs and remove saved definitions. These tools act on VMs started by this server. Use -policy to limit the saved policies available for new VMs. With -any-vm the client can also act on other VMs you own. In this mode a failed clean shutdown can lead to a forced power-off.\n\nTo allow file transfers, also set -dir DIR. The client can send files from DIR and receive files under DIR/VMNAME/. It cannot manage secrets, firewall rules, peers, image keys or builds.", usage: "mcp [-allow-run] [-policy NAME[,NAME...]] [-any-vm] [-dir DIR]", ownHelp: true, flags: "allow-run policy=policies any-vm dir=file"},
	{path: "watch", section: "Other", brief: "watch -json VM", about: "Send the status of a running VM to another program", usage: "watch -json [-stdin-cancel] [-instance ID] VM", notes: "Prints one JSON object in each line: first the whole status, then what changes, until the VM stops. It shows the state, what the guest uses, the network activity, the byte budget and the controls. For people, scuro dashboard shows the same.", ownHelp: true, flags: "json instance=word stdin-cancel", args: "running"},
	{path: "terminal", section: "Other", brief: "terminal -json VM", about: "Show a terminal in a VM in another program", usage: "terminal -json [-ssh] [-instance ID] [-cols N] [-rows N] VM [COMMAND...]", notes: "For a program such as Scuro Desktop. It opens a shell through the guest agent, or logs in with -ssh. It prints one JSON object in each line: the lines of the screen that changed, with their colors. It reads keys and text the same way. The terminal ends when standard input closes. For people, scuro exec -tty and scuro ssh open the same in this terminal.", ownHelp: true, flags: "json ssh instance=word cols=word rows=word", args: "running"},
	{path: "session", section: "Other", brief: "session -json", about: "Run commands for another program over one connection", usage: "session -json\nsession -unpack DIR [-bytes N]\nsession -pack DIR", notes: "For a program such as Scuro Desktop, which manages this host over SSH. It reads one JSON object in each line: a command of Scuro to run, by its arguments. It prints one JSON object in each line: parts of the output, and the exit status. The commands run at the same time, each with the permissions of this user. The session ends when standard input closes.\n\n-unpack and -pack are for copies to and from this host. They read and write a tar archive.", ownHelp: true, flags: "json pack=file unpack=file bytes=word"},
	{path: "completion", section: "Other", brief: "completion SHELL", about: "Print a completion script (bash, zsh, fish)", notes: "Completes commands, flags, resource names and local paths.\n\n  bash: source <(scuro completion bash)\n  zsh:  scuro completion zsh > ~/.zfunc/_scuro   (add ~/.zfunc to fpath before compinit)\n  fish: scuro completion fish > ~/.config/fish/completions/scuro.fish"},
	{path: "completion bash", about: "Print the bash completion script", usage: "completion bash"},
	{path: "completion zsh", about: "Print the zsh completion script", usage: "completion zsh"},
	{path: "completion fish", about: "Print the fish completion script", usage: "completion fish"},
	{path: "release", section: "Other", brief: "release verify", about: "%s", rows: [][2]string{{"release verify", "Verify a downloaded release"}}},
	{path: "release verify", about: "Check a downloaded release asset against the signed checksum list", usage: "release verify -key FILE -sums FILE -signature FILE ASSET\nrelease verify -key FILE -sums FILE -signature FILE -all", flags: "key=file sums=file signature=file all", args: "file"},
	{path: "release sign", about: "Sign a checksum list (maintainers)", usage: "release sign -key FILE -sums FILE", flags: "key=file sums=file"},
	{path: "uninstall", section: "Other", brief: "uninstall", about: "Remove Scuro from this host. -purge also removes its data", flags: "check purge y", notes: "Removes the programs, services, firewall table, guides and the ~/.ssh/config settings of a source or release-archive install. VMs, images, vaults, keys and settings stay. -purge deletes them too, after you type delete. Run it as your regular user. It asks for sudo. Stop the VMs and return any GPU to the host first. Use the package manager to remove a packaged Scuro.", usage: "uninstall [-check] [-purge | -y]", ownHelp: true},
	{path: "version", section: "Other", about: "Show the build version", usage: "version [-json]", flags: "json"},
	{path: "help", section: "Other", brief: "help [COMMAND]", about: "Show this list or the help of a command", usage: "help [COMMAND [ACTION] | guide [NAME] | -all]", notes: "A guide is a page of the documentation, named like its file: scuro help guide storage. A word that is not a command but names a guide shows that guide.", flags: "all"},
	{path: "peer", section: "Experimental", brief: "peer ACTION", about: "Pair with another Scuro host: %s", notes: "Peering is experimental. Use sudo scuro peer enable to turn it on."},
	{path: "peer enable", about: "Turn on peering on this host (sudo)", usage: "peer enable"},
	{path: "peer disable", about: "Turn off peering, and keep the paired hosts (sudo)", usage: "peer disable"},
	{path: "peer id", about: "Show this host's peer key fingerprint", usage: "peer id"},
	{path: "peer ls", about: "List the paired hosts", usage: "peer ls [-json]", flags: "json"},
	{path: "peer pair", about: "Show a one-time code and wait for the other host to connect", usage: "peer pair [-as NAME] [-timeout SECONDS]", flags: "as=word timeout=word"},
	{path: "peer add", about: "Pair with a host that is waiting in peer pair", usage: "peer add [-name NAME] [-code CODE] ssh://USER@HOST[:PORT]", flags: "name=word code=word", args: "word"},
	{path: "peer rm", about: "Remove a paired host", usage: "peer rm NAME", args: "peer-name"},
	{path: "peer ping", about: "Check the link to a paired host", usage: "peer ping NAME", args: "peer-name"},
	{path: "peer via", about: "Change a paired host's address", usage: "peer via NAME ssh://USER@HOST[:PORT]", args: "peer-name word"},
	{path: "peer ssh-key", about: "Show this host's restricted ssh key for peers", usage: "peer ssh-key"},
	{path: "peer ssh-allow", about: "Let the SSH key of a peer connect to Scuro on this host", usage: "peer ssh-allow KEY", args: "word"},
	{path: "daemon", section: "Plumbing", brief: "daemon [flags]", about: "Run the daemon and policy router (scuro user)", usage: "daemon [flags]", ownHelp: true},
}

// completionCmds finds a command path's entry.
var completionCmds = indexCommands(commandTable)

func indexCommands(table []commandSpec) map[string]commandSpec {
	m := make(map[string]commandSpec, len(table))
	for _, c := range table {
		if _, dup := m[c.path]; dup {
			panic("command table lists " + c.path + " twice")
		}
		m[c.path] = c
	}
	return m
}

// actions lists the direct subcommands of path, in table order, without the
// internal ones.
func actions(path string) []commandSpec {
	var out []commandSpec
	prefix := path + " "
	for _, c := range commandTable {
		if rest, ok := strings.CutPrefix(c.path, prefix); ok && !strings.Contains(rest, " ") && !c.internal {
			out = append(out, c)
		}
	}
	return out
}

// actionList is "ls, show, rm" for the actions of path.
func actionList(path string) string {
	var names []string
	for _, c := range actions(path) {
		names = append(names, strings.TrimPrefix(c.path, path+" "))
	}
	return strings.Join(names, ", ")
}

func withActions(text, path string) string {
	if strings.Contains(text, "%s") {
		return strings.Replace(text, "%s", actionList(path), 1)
	}
	return text
}

// overviewText renders `scuro help` (all false) or `scuro help -all`.
func overviewText(all bool) string {
	var b strings.Builder
	b.WriteString("Usage: scuro COMMAND [arguments]\n")
	b.WriteString("       scuro help COMMAND       Show the arguments and flags of one command\n")
	b.WriteString("       scuro help guide [NAME]  List the guides, or show one\n")
	b.WriteString(helpStartRows)
	sections := overviewSections
	if all {
		sections = append(slices.Clone(sections), moreSections...)
	}
	for _, s := range sections {
		fmt.Fprintf(&b, "\n%s\n", s)
		if s == "Plumbing" {
			b.WriteString(plumbingRows)
		}
		for _, c := range commandTable {
			if c.section != s {
				continue
			}
			rows := c.rows
			if len(rows) == 0 {
				left := c.brief
				if left == "" {
					left = c.path
				}
				rows = [][2]string{{left, c.about}}
			}
			for _, r := range rows {
				fmt.Fprintf(&b, "  %-26s %s\n", r[0], withActions(r[1], c.path))
			}
		}
		if s == "Other" {
			b.WriteString("\nSee scuro help COMMAND for available flags and exit codes.\n")
			if !all {
				b.WriteString("See scuro help -all for experimental commands, such as peer.\n")
			}
		}
	}
	return fitWidth(b.String())
}

// helpStartRows come first in `scuro help`: the commands of a first session.
const helpStartRows = `
Start
  doctor                     Check that this machine can run Scuro
  create -connect LABEL      Create a VM, start it and log in over SSH
  dashboard                  Live, keyboard-driven view in this terminal
`

// plumbingRows are the forms of user commands that services and the
// installer run.
const plumbingRows = `  firewall -router-uid N     Print the host nftables ruleset
  forward -stdio NAME PORT   Join stdin and stdout to a port (for ssh)
  agent install -root DIR    Work on a mounted root file system
  agent edit-disk            Change a disk copy in place (run by agent install)
`

// usageLines renders the synopsis lines of c, the first after "Usage: ".
func usageLines(c commandSpec) []string {
	var out []string
	for _, l := range strings.Split(c.usage, "\n") {
		if l == "" {
			continue
		}
		if !strings.HasPrefix(l, "sudo ") {
			l = "scuro " + l
		}
		out = append(out, l)
	}
	return out
}

// commandHelp renders the help of one table entry: its own usage and about,
// then each action with its usage and about, then its notes.
func commandHelp(c commandSpec) string {
	var b strings.Builder
	first := true
	line := func(s string) {
		if first {
			b.WriteString("Usage: " + s + "\n")
			first = false
		} else {
			b.WriteString("       " + s + "\n")
		}
	}
	acts := actions(c.path)
	for _, l := range usageLines(c) {
		line(l)
	}
	if len(acts) == 0 {
		if first {
			line("scuro " + c.path)
		}
		if c.about != "" {
			b.WriteString("\n" + wrapAt(withActions(c.about, c.path)+".", helpColumns, "") + "\n")
		}
	} else {
		if !first && c.about != "" && !strings.Contains(c.about, "%s") {
			b.WriteString("           " + wrapAt(c.about, helpColumns-11, strings.Repeat(" ", 11)) + "\n")
		}
		for _, a := range acts {
			lines := usageLines(a)
			if len(lines) == 0 {
				lines = []string{"scuro " + a.path}
			}
			for _, l := range lines {
				line(l)
			}
			if a.about != "" {
				b.WriteString("           " + wrapAt(a.about, helpColumns-11, strings.Repeat(" ", 11)) + "\n")
			}
		}
	}
	if c.notes != "" {
		b.WriteString("\n" + wrapNotes(c.notes))
	}
	return fitWidth(b.String())
}

// wrapNotes wraps each paragraph of notes (paragraphs are separated by a
// blank line) to helpColumns. A paragraph with indented lines is a list or
// an example and is kept as written.
func wrapNotes(notes string) string {
	var b strings.Builder
	for i, para := range strings.Split(strings.TrimSpace(notes), "\n\n") {
		if i > 0 {
			b.WriteString("\n")
		}
		if strings.Contains(para, "\n ") || strings.HasPrefix(para, " ") {
			b.WriteString(para + "\n")
			continue
		}
		b.WriteString(wrapAt(para, helpColumns, "") + "\n")
	}
	return b.String()
}

// usageOf is the help of path, for a command to print when it is used
// wrongly.
func usageOf(path string) string {
	c, ok := completionCmds[path]
	if !ok {
		panic("no command table entry for " + path)
	}
	return commandHelp(c)
}

// helpRequest finds a -h, -help or --help that asks for help on a command in
// args, and returns the command path it is for. Values of flags that take one
// and everything after "--" or after the first operand of a command whose
// operands come last are not looked at.
func helpRequest(args []string) (commandSpec, bool) {
	c, i, found := specFor(args)
	if !found {
		return c, false
	}
	takesValue := map[string]bool{}
	for _, f := range strings.Fields(c.flags) {
		if name, _, ok := strings.Cut(f, "="); ok {
			takesValue[name] = true
		}
	}
	for ; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "-h" || a == "-help" || a == "--help":
			return c, true
		case a == "--":
			return c, false
		case strings.HasPrefix(a, "-"):
			name := strings.TrimLeft(a, "-")
			if !strings.Contains(name, "=") && takesValue[name] {
				i++
			}
		case c.trailing:
			return c, false
		}
	}
	return c, false
}

// specFor finds the command that args start with, and how many words of args
// name it ("vault backup" is two).
func specFor(args []string) (c commandSpec, words int, found bool) {
	for ; words < len(args); words++ {
		path := args[words]
		if found {
			path = c.path + " " + args[words]
		}
		next, ok := completionCmds[path]
		if !ok {
			break
		}
		c, found = next, true
	}
	return c, words, found
}

// hoistOptions moves a command's options in front of its other arguments, so that
// "vault backup NAME -recipient-file KEY" works like "vault backup -recipient-file KEY NAME".
// A word that is not one of the command's options stays where it is.
func hoistOptions(args []string) []string {
	c, words, found := specFor(args)
	if !found || c.interspersed || c.trailing || c.flags == "" || words >= len(args) {
		return args
	}
	takesValue := map[string]bool{}
	for _, f := range strings.Fields(c.flags) {
		name, kind, _ := strings.Cut(f, "=")
		takesValue[name] = kind != ""
	}
	var opts, rest []string
	tail := args[words:]
	for i := 0; i < len(tail); i++ {
		a := tail[i]
		if a == "--" {
			rest = append(rest, tail[i:]...)
			break
		}
		if len(a) < 2 || a[0] != '-' {
			rest = append(rest, a)
			continue
		}
		name, _, inline := strings.Cut(strings.TrimLeft(a, "-"), "=")
		value, known := takesValue[name]
		switch {
		case !known || name == "h" || name == "help":
			rest = append(rest, a)
		case value && !inline && i+1 < len(tail):
			opts = append(opts, a, tail[i+1])
			i++
		default:
			opts = append(opts, a)
		}
	}
	out := append(append([]string{}, args[:words]...), opts...)
	return append(out, rest...)
}

// notesOf is the notes of a command path, wrapped for help, with a blank line
// before them. A command that prints its own help puts them under its usage.
func notesOf(path string) string {
	c, ok := completionCmds[path]
	if !ok || c.notes == "" {
		return ""
	}
	return "\n" + wrapNotes(c.notes)
}

// writeHelp prints the help of c on stdout. A command with flags of its own
// is asked for its help; everything else comes from the table.
func writeHelp(c commandSpec, stdout io.Writer) int {
	if !c.ownHelp {
		io.WriteString(stdout, commandHelp(c)+guideLine(c.path))
		return 0
	}
	var out, help strings.Builder
	dispatch(append(strings.Fields(c.path), "-h"), &out, &help)
	text := out.String() + help.String()
	if !strings.HasPrefix(text, "Usage:") {
		text = commandHelp(c) + text
	}
	io.WriteString(stdout, fitWidth(text)+guideLine(c.path))
	return 0
}

// guideLine points from a command's help to the guide that explains it, as
// docs/index.json names it.
func guideLine(path string) string {
	top, _, _ := strings.Cut(path, " ")
	if p, ok := guideIndex.GuideFor(top); ok {
		return "\nRead more: scuro help guide " + p.Name + "\n"
	}
	return ""
}

func (s commandSpec) argKind(index int) string {
	for i, kind := range strings.Fields(s.args) {
		if tail, repeat := strings.CutPrefix(kind, "..."); repeat {
			return tail
		}
		if i == index {
			return kind
		}
	}
	return ""
}
