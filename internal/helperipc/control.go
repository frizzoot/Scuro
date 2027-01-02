package helperipc

const (
	OpControlStatus = "control-status"
	// OpControl changes a control. With Name, network-block and network-restore
	// act on that running VM alone. A daemon that does not know this refuses the
	// request, so it never acts on all VMs in its place.
	OpControl             = "control"
	ControlNetworkBlock   = "network-block"
	ControlNetworkRestore = "network-restore"
	ControlVMsPause       = "vms-pause"
	ControlVMsResume      = "vms-resume"
)

// ControlStatus is live daemon state, never a dashboard preference. Own holds
// and host-wide holds are separate so releasing one cannot undo the other.
type ControlStatus struct {
	All            bool        `json:"all"`
	Network        bool        `json:"network"`
	VMs            bool        `json:"vms"`
	Releasing      bool        `json:"releasing,omitempty"`
	HostNetwork    bool        `json:"host_network"`
	HostVMs        bool        `json:"host_vms"`
	TrafficBlocked bool        `json:"traffic_blocked"`
	Durable        bool        `json:"durable"`
	Problem        string      `json:"problem,omitempty"`
	VM             []ControlVM `json:"vm,omitempty"`
	Unknown        int         `json:"unknown,omitempty"` // live instances without verified ownership
}

type ControlVM struct {
	Name    string `json:"name"`
	State   string `json:"state"`
	GPU     bool   `json:"gpu,omitempty"`
	Managed bool   `json:"managed"` // recorded by these controls
	// Resumes: it ran when it was paused, so the end of the pause resumes it.
	Resumes bool   `json:"resumes,omitempty"`
	Problem string `json:"problem,omitempty"`
	// NetworkBlocked: the network of this boot of the VM is blocked on its own,
	// by root when NetworkByRoot is set. Only root can then restore it.
	NetworkBlocked bool `json:"network_blocked,omitempty"`
	NetworkByRoot  bool `json:"network_by_root,omitempty"`
}

// VMInfo.NetworkBlocks values.
const (
	NetworkBlockHost = "host" // the whole host, by root
	NetworkBlockUser = "user" // all VMs of the owner
	NetworkBlockVM   = "vm"   // this boot of this VM
)
