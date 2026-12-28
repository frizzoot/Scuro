// Package daemon is the unprivileged long-running half of the host binary.
// It keeps the registry of running VMs, runs the router on vsock, and
// serves the CLI on a unix socket. Anything needing root goes to the
// helper.
package daemon

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/user"
	"path/filepath"
	"reflect"
	"strconv"
	"sync"
	"time"

	"scuro/internal/accept"
	"scuro/internal/buildinfo"
	"scuro/internal/chansec"
	"scuro/internal/helperipc"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/router"
	"scuro/internal/sdnotify"
)

// DefaultSocket is where the daemon serves the CLI.
const DefaultSocket = "/run/scuro/daemon.sock"

// ErrCLIUserDenied identifies a host UID outside the CLI allowlist.
var ErrCLIUserDenied = errors.New("this user may not use Scuro")

// CLI protocol: same request/response shapes as the helper, distinct
// message types.
const (
	TypeRequest  proto.Type = 0x50
	TypeResponse proto.Type = 0x51
)

// Helper is the subset of the privileged helper the daemon uses.
type Helper interface {
	Do(req helperipc.Request) (*helperipc.Response, error)
}

// Streamer is a Helper that can also open a stream: the connection stays open
// after the reply and carries the bytes of the op (OpConsole). The daemon
// reports an error for a helper that cannot.
type Streamer interface {
	Open(req helperipc.Request) (net.Conn, error)
}

// SocketHelper talks to scuro-helper over its unix socket.
type SocketHelper string

func (s SocketHelper) Do(req helperipc.Request) (*helperipc.Response, error) {
	return helperipc.Call(string(s), req, 3*time.Minute)
}

// Open implements Streamer.
func (s SocketHelper) Open(req helperipc.Request) (net.Conn, error) {
	return helperipc.Open(string(s), req, 10*time.Second)
}

// Daemon serves the CLI.
type Daemon struct {
	// RecoverRuntime keeps restart records only in the surviving root helper.
	// Production enables it with helper-held router identities.
	RecoverRuntime   bool
	recoveryProblems map[string]string // instance -> diagnostic; immutable after startup
	Controls         *Controls
	CutTraffic       func() int // router.CutBlocked, closes pending and established data operations
	controlMu        sync.Mutex // serializes control transitions

	// Forward joins c to a port in a VM. router.ServeHost, in production.
	Forward func(c net.Conn, name, expected string, port int, probe bool, reply func(code string) error)
	// Exec joins c to the guest agent of a VM to run a command or copy files.
	// router.ServeHostExec, in production.
	Exec func(c net.Conn, name, expected string, req proto.ExecRequest, reply func(code, msg string) error)
	// Revalidate closes open streams the policies in force no longer allow
	// and returns how many. router.Revalidate, in production.
	Revalidate func() int
	// PeerPing checks the link to a paired host and returns its host name.
	// nil: peers are not enabled on this host.
	PeerPing func(ctx context.Context, name string) (string, error)
	// PeerBridge serves one paired host over c, which carries its TLS
	// handshake (OpPeerBridge). It returns when the link ends.
	PeerBridge func(c net.Conn) error
	// PeerSSHKey returns the public ssh key paired hosts add to reach this one
	// through ssh (OpPeerSSHKey), making it on first use.
	PeerSSHKey func() (string, error)
	// PeerRefresh reads administrator-owned pins and closes revoked links.
	PeerRefresh func() error
	// Attest checks a VM's TPM quote. router.Attest, in production.
	Attest func(name, instance string) (*helperipc.Attestation, error)
	Helper Helper
	VMs    *Registry
	// ID is the router's key. nil means the host opted out of secure
	// channels for every VM (scuro daemon -insecure-no-secure-channel).
	ID    *chansec.Identity
	Log   *slog.Logger
	Users *Users // who may use the CLI socket (root always may)
	// NoOwners turns VM ownership off: every allowed uid may manage every VM
	// (scuro daemon -insecure-no-vm-owners).
	NoOwners bool
	// Shutdown asks a VM's agent for a clean stop. router.Shutdown, in
	// production; nil means every stop is forced.
	Shutdown         func(name string) error
	ShutdownInstance func(name, expected string) error
	// Stats asks a VM's agent for its health and resource use. router.Stats,
	// in production; nil means ps shows no health.
	Stats func(name string) (*helperipc.VMStats, error)
	// Saved holds the VMs that can be started again by name. nil: an
	// in-memory set, lost when the daemon stops.
	Saved *Saved
	// Secrets holds the values behind credential swap. nil: secrets are
	// unavailable.
	Secrets *Secrets
	// ResetSecrets starts a new secret store after the root user asked for it
	// (OpSecretReset) and returns how many secrets it removed. nil: a plain
	// store, as on a host without a TPM.
	ResetSecrets func() (int, error)
	// NoInspect mirrors the router's: read-only egress and credential swap
	// are off for every VM (scuro daemon -no-inspect). Only used to label VMs.
	NoInspect bool
	savedOnce sync.Once
	mu        sync.Mutex // serializes start/stop
	// Under mu. Routing entries are disposable, but a guest reboot must
	// survive the interval between helper exit and the next launch.
	guestReboots map[string]guestReboot
	hostStops    map[string]int // name -> explicit stops in progress
	imgMu        sync.Mutex     // guards imgOwners
	imgOwners    *imageOwners
}

// canManage reports whether uid may stop, read the log of, forward to or
// re-rule the VM called name: its owner and root may; everyone else may not.
// For a VM outside the router registry, live ownership comes from the helper;
// a saved definition never overrides an already-running instance's owner.
func (d *Daemon) canManage(uid int, name string) error {
	if d.NoOwners || uid == 0 {
		return nil
	}
	v, ok := d.VMs.ByName(name)
	if ok && v.Owner == uid {
		return nil
	}
	if !ok {
		if d.Helper == nil {
			return errors.New("live VM ownership is unavailable")
		}
		live, up, err := d.helperVM(name)
		if err != nil {
			return err
		}
		if up {
			if live.OwnerUID != nil && *live.OwnerUID == uid {
				return nil
			}
			return fmt.Errorf("%s is a live VM whose owner does not match this user", name)
		}
		// A stopped (or not yet registered) VM belongs to whoever saved it.
		if sv, saved := d.saved().Get(name); saved {
			if sv.Owner == uid {
				return nil
			}
			d.Log.Warn("refused: not the VM's owner", "name", name, "uid", uid, "owner", sv.Owner)
			return fmt.Errorf("%s belongs to %s, and only its owner or root may do that", name, ownerName(sv.Owner))
		}
		return fmt.Errorf("%s is not running and has no saved definition here. Start it first (only root may manage VMs this daemon does not know)", name)
	}
	d.Log.Warn("refused: not the VM's owner", "name", name, "uid", uid, "owner", v.Owner)
	return fmt.Errorf("%s belongs to %s, and only its owner or root may do that", name, ownerName(v.Owner))
}

// ownerName shows a uid as a user name, or "uid N" if it has none.
func ownerName(uid int) string {
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		return u.Username
	}
	return "uid " + strconv.Itoa(uid)
}

func (d *Daemon) canManageSaved(uid int, sv SavedVM) error {
	if d.NoOwners || uid == 0 || sv.Owner == uid {
		return nil
	}
	return fmt.Errorf("the saved definition of %s belongs to %s", sv.Name, ownerName(sv.Owner))
}

// DoAs handles one CLI request from the host user uid.
func (d *Daemon) DoAs(uid int, req helperipc.Request) helperipc.Response {
	if req.Placement != nil {
		return helperipc.Response{Error: "vault placement requires a direct root connection"}
	}
	if len(req.Runtime) > 0 {
		return helperipc.Response{Error: "runtime records are helper-only"}
	}
	if req.BackupRecipient != "" || len(req.BackupIdentity) > 0 {
		return helperipc.Response{Error: "vault backup operations require a streaming connection"}
	}
	if (req.ExpectedInstance != "" && req.Op != helperipc.OpStop && req.Op != helperipc.OpRestart && req.Op != helperipc.OpPause && req.Op != helperipc.OpResume && req.Op != helperipc.OpRemove && req.Op != helperipc.OpSSHLogin && req.Op != helperipc.OpNetActivity && req.Op != helperipc.OpStartSaved && req.Op != helperipc.OpStartPlan) ||
		(req.Op != helperipc.OpStart && req.Op != helperipc.OpStartPlan && (req.ReuseVault || req.ReuseDisk)) || req.Reattach != "" || req.RequireNewVault || req.Peer != "" ||
		(req.Op != helperipc.OpVaultRemove && req.ExpectedVaultID != "") ||
		(req.Op != helperipc.OpDiskRemove && req.ExpectedDiskID != "") ||
		(req.Op != helperipc.OpImageRemove && req.ExpectedManifest != "") ||
		(req.ExpectedDefinition != "" && req.Op != helperipc.OpStartSaved && req.Op != helperipc.OpStartPlan && req.Op != helperipc.OpRemove && req.Op != helperipc.OpLabel) ||
		((req.SavedPolicy != "" || req.SavedBase != "") && req.Op != helperipc.OpApply) ||
		(req.ControlAction != "" && req.Op != helperipc.OpControl) || (req.UpgradeID != "" && req.Op != helperipc.OpVaultUpgrade) ||
		(req.Label != "" && req.Op != helperipc.OpCreate && req.Op != helperipc.OpClone && req.Op != helperipc.OpLabel && req.Op != helperipc.OpHostname && req.Op != helperipc.OpStart) {
		return helperipc.Response{Error: "unexpected control fields"}
	}
	if req.Op == helperipc.OpControl || req.Op == helperipc.OpControlStatus {
		return d.controlRequest(uid, req)
	}
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	switch req.Op {
	case helperipc.OpUpgradeCheck:
		if uid != 0 || !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpUpgradeCheck}) {
			return fail(errors.New("upgrade check requires root and accepts no fields"))
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if !helperipc.UpgradeInProgress() {
			return fail(errors.New("upgrade admission marker is missing"))
		}
		// Waiting for the daemon lock drains any start that passed admission
		// before the installer created the marker.
		list, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
		if err != nil {
			return fail(err)
		}
		if list.Error != "" {
			return fail(errors.New(list.Error))
		}
		if len(list.VMs) != 0 {
			return fail(errors.New("VMs are running or paused. Stop them with scuro stop NAME, then retry the operation."))
		}
		return helperipc.Response{}
	case helperipc.OpBuildInfo:
		if !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpBuildInfo}) {
			return fail(errors.New("daemon: build-info accepts no fields"))
		}
		i := buildinfo.Current()
		components := []buildinfo.Component{{Component: "daemon_router", Running: &i, Status: "reported"}, {Component: "helper", Status: buildinfo.Unknown}}
		r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpBuildInfo})
		if err != nil {
			components[1].Note = "Helper identity unavailable"
		} else if r != nil && r.Error == "" && r.Build != nil && r.Build.Validate() == nil {
			components[1].Running = r.Build
			components[1].Status = "reported"
		} else {
			components[1].Note = "Helper identity unavailable. Rebuild and install the components together"
		}
		return helperipc.Response{Builds: components}
	case helperipc.OpStart:
		d.mu.Lock()
		defer d.mu.Unlock()
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil {
			return fail(err)
		}
		if err := d.admitNewVM(uid, p, req); err != nil {
			return fail(err)
		}
		resp := d.startLocked(uid, uid, req.Policy, req.Image, req.Forget, req.LoginKeys, "", reattachOf(req))
		if resp.Error == "" && req.Label != "" {
			d.labelStarted(&resp, p.Name, req.Label)
		}
		return resp
	case helperipc.OpStop:
		if req.ExpectedInstance != "" {
			return d.stopInstance(uid, req)
		}
		timeout, err := stopTimeout(req.Timeout)
		if err != nil {
			return fail(err)
		}
		note, err := d.stopVM(uid, req.Name, req.Force, timeout)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Log: note}
	case helperipc.OpPause, helperipc.OpResume:
		return d.pause(uid, req)
	case helperipc.OpStartSaved:
		return d.boot(uid, req)
	case helperipc.OpStartPlan:
		return d.startPlan(uid, req)
	case helperipc.OpRestart:
		return d.restart(uid, req)
	case helperipc.OpClone:
		return d.clone(uid, req)
	case helperipc.OpCreate:
		return d.create(uid, req)
	case helperipc.OpLabel:
		return d.setLabel(uid, req)
	case helperipc.OpHostname:
		return d.suggestHostname(req)
	case helperipc.OpRemove:
		return d.removeInstance(uid, req.Name, req.ExpectedInstance, req.ExpectedDefinition)
	case helperipc.OpApply:
		d.mu.Lock()
		defer d.mu.Unlock()
		p, err := policy.Parse([]byte(req.Policy))
		if err != nil {
			return fail(err)
		}
		// The policy names the VM it changes. A caller that also names the
		// VM it chose gets a refusal when the two differ, never a change to
		// another VM.
		if req.Name != "" && req.Name != p.Name {
			return fail(fmt.Errorf("the policy sent is for %s, not for the selected VM %s. Nothing was changed", p.Name, req.Name))
		}
		// A stop or restart in progress holds the definition it read. A change
		// now could be undone by the restart, so it waits for the stop to end.
		if !req.DryRun && d.hostStops[p.Name] != 0 {
			return fail(fmt.Errorf("%s has a stop or restart in progress. Nothing was changed. Apply again after it finishes", p.Name))
		}
		// The saved copy of a running VM whose saved rules differ: the
		// caller made the same change to it, so other differences stay.
		var savedText string
		if req.SavedPolicy != "" {
			text, err := d.checkSavedPolicy(uid, p, req.SavedPolicy, req.SavedBase)
			if err != nil {
				return fail(err)
			}
			savedText = text
		}
		// A stopped saved VM keeps the new policy for its next start.
		if _, running := d.VMs.ByName(p.Name); !running {
			if _, saved := d.saved().Get(p.Name); saved {
				res, summary, err := d.applySaved(uid, p, req.Policy, req.DryRun, req.ApplyBase)
				if err != nil {
					return fail(err)
				}
				return helperipc.Response{Log: summary, Apply: &res}
			}
		}
		owner := -1 // of the running VM; apply refuses when there is none
		if v, running := d.VMs.ByName(p.Name); running {
			owner = v.Owner
		}
		res, summary, err := d.apply(uid, p, req.DryRun, req.ApplyBase)
		if err != nil {
			resp := fail(err)
			var change livePolicyChangeError
			if errors.As(err, &change) {
				resp.Apply = &helperipc.ApplyResult{RequiresStop: true}
			}
			return resp
		}
		if req.DryRun {
			// Whether the next start would use other rules: a live change
			// whose save failed leaves the saved policy behind.
			next := req.Policy
			if savedText != "" {
				next = savedText
			} else if sv, ok := d.savedOf(p.Name, owner); ok {
				next = sv.Policy
			}
			old, err := policy.Parse([]byte(next))
			res.SavedDiffers = err != nil || !sameRules(old, p)
			// What the save changes for the next start: the policy saved
			// now against the one that would be kept. A grant there is
			// asked about even when the live rules already have it.
			keep := req.Policy
			if savedText != "" {
				keep = savedText
			}
			if cur := d.savedPolicyText(p.Name, owner); cur != "" && cur != keep {
				curPol, cerr := policy.Parse([]byte(cur))
				keepPol, kerr := policy.Parse([]byte(keep))
				if cerr == nil && kerr == nil {
					res.SavedChanges = diffNetwork(&curPol.Network, &keepPol.Network)
					if what := changedOutsideNetwork(curPol, keepPol); what != "" {
						res.SavedChanges = append(res.SavedChanges, "~ "+what)
					}
					res.SavedOnlyRemoves = changedOutsideNetwork(curPol, keepPol) == "" && onlyRemoves(&curPol.Network, &keepPol.Network)
				} else {
					res.SavedChanges = []string{"~ saved policy"}
				}
				if !res.SavedOnlyRemoves {
					res.OnlyRemoves = false
				}
			}
			return helperipc.Response{Log: summary, Apply: &res}
		}
		// Keep the rules in force for the next start of this VM, or the
		// saved copy with the same change.
		keep := req.Policy
		if savedText != "" {
			keep = savedText
		}
		if sv, ok := d.saved().Get(p.Name); ok && sv.Owner != owner {
			// Another user's definition has the name. It stays as it is,
			// so these rules have nowhere to be saved.
			d.Log.Warn("applied policy not saved: the saved definition has another owner", "name", p.Name, "owner", owner, "saved_owner", sv.Owner)
			res.SaveFailed = true
			summary += "  WARNING: could not save these rules for the next start; the saved definition with this hostname belongs to another user.\n"
		} else if ok && sv.Policy != keep {
			sv.Policy, sv.Saved = keep, 0
			if err := d.saved().Put(sv); err != nil {
				d.Log.Warn("could not save the applied policy for the next start", "name", sv.Name, "err", err)
				// The change is live, but a restart would bring back the old
				// rules, which may be wider. Say so rather than stay quiet.
				res.SaveFailed = true
				summary += "  WARNING: could not save these rules for the next start; a restart will use the old ones. Apply again once the problem is fixed.\n"
			}
		}
		return helperipc.Response{Log: summary, Apply: &res}
	case helperipc.OpSecretSetTyped, helperipc.OpSecretListTyped:
		return d.typedSecretOperation(uid, req)
	case helperipc.OpSecretReset:
		return d.resetSecrets(uid, req)
	case helperipc.OpSecretRemove:
		if err := d.removeSecret(uid, req.Name); err != nil {
			return fail(err)
		}
		d.Log.Info("secret removed", "secret", req.Name, "by_uid", uid)
		return helperipc.Response{}
	case helperipc.OpVaults, helperipc.OpVaultRemove, helperipc.OpDisks, helperipc.OpDiskRemove:
		// The helper decides by owner: a user sees and removes their own
		// vaults, root any.
		resp, err := d.Helper.Do(helperipc.Request{Op: req.Op, Name: req.Name, Owner: uid, ExpectedVaultID: req.ExpectedVaultID, ExpectedDiskID: req.ExpectedDiskID})
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpVaultShow:
		return d.vaultShow(uid, req.Name)
	case helperipc.OpVaultUpgrade:
		return d.vaultUpgrade(uid, req)
	case helperipc.OpImageRemove:
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.canChangeImage(uid, req.Name); err != nil {
			return fail(err)
		}
		return d.removeImage(req.Name, req.ExpectedManifest)
	case helperipc.OpImageSign:
		// Refuse a field this case would otherwise drop without a word.
		if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Name: req.Name, Manifest: req.Manifest, Signature: req.Signature, PreserveManifest: req.PreserveManifest}) {
			return fail(errors.New("unexpected image signing fields"))
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.canChangeImage(uid, req.Name); err != nil {
			return fail(err)
		}
		owners := d.imageOwners()
		var recorded, unreadable bool
		if !d.NoOwners {
			_, found, err := owners.get(req.Name)
			if err != nil && uid != 0 {
				return fail(fmt.Errorf("cannot read image ownership: %w", err))
			}
			recorded, unreadable = found, err != nil
		}
		// Commit the ownership boundary before publishing the signature.
		// Retain it if the helper reply is lost: publishing may have succeeded.
		claimed := !d.NoOwners && !recorded
		if claimed {
			if err := owners.set(req.Name, uid); err != nil {
				return fail(fmt.Errorf("cannot record image ownership: %w", err))
			}
		}
		resp, err := d.Helper.Do(req)
		if err != nil {
			return fail(err)
		}
		// A helper error can arrive after a partial signature update. Keep
		// the owner record then, so the partially changed image stays
		// protected. Only when the helper says that it wrote nothing does the
		// record made above go again. One that replaced an unreadable record
		// stays: the image may have had an owner.
		unchanged := resp.Error != "" && resp.ImageSignUnchanged
		resp.ImageSignUnchanged = false // for the daemon only
		if claimed && !unreadable && unchanged {
			if err := owners.forget(req.Name); err != nil {
				d.Log.Error("cannot remove the owner record of an image that was not signed", "image", req.Name, "uid", uid, "err", err)
				resp.Error += fmt.Sprintf(". The image is unchanged, but %s is now recorded as its owner, and that record could not be removed: %v", ownerName(uid), err)
			}
		}
		return *resp
	case helperipc.OpImageRecover, helperipc.OpImageReconcile:
		if uid != 0 {
			return fail(errors.New("image work recovery requires root"))
		}
		if (req.Image != "" && !helperipc.ValidImageName(req.Image)) ||
			(req.Op == helperipc.OpImageReconcile && req.Image == "") ||
			!reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Image: req.Image}) {
			return fail(errors.New("unexpected image recovery fields"))
		}
		resp, err := d.Helper.Do(req)
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpImageVerify:
		if !helperipc.ValidImageName(req.Name) || !reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Name: req.Name}) {
			return fail(errors.New("expected one installed image name"))
		}
		resp, err := d.Helper.Do(req)
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpImages:
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpImages})
		if err != nil {
			return fail(err)
		}
		if !d.NoOwners {
			for i := range resp.Images {
				if uid, ok, err := d.imageOwners().get(resp.Images[i].Name); err == nil && ok {
					resp.Images[i].Owner = ownerName(uid)
				}
			}
		}
		return *resp
	case helperipc.OpLogs:
		owner := uid
		if d.NoOwners {
			owner = 0
		}
		if at := req.Follow; at != nil && at.Instance != "" {
			// A reader asks this again and again, so it must not hold up a stop
			// or a pause. No lock is needed: the boot is named, and the helper
			// knows the owner of each boot.
			resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpLogs, Name: req.Name, Owner: owner, Follow: at})
			if err != nil {
				return fail(err)
			}
			return *resp
		}
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.canManage(uid, req.Name); err != nil {
			return fail(err)
		}
		if _, routed := d.VMs.ByName(req.Name); routed {
			if _, err := d.streamInstance(req.Name); err != nil {
				// Once the VM is stopped, use the helper's live ownership
				// or the saved definition, never the stale registry entry.
				d.VMs.Remove(req.Name)
				if err := d.canManage(uid, req.Name); err != nil {
					return fail(err)
				}
			}
		}
		// Rebuild the request so only the logs fields reach the helper.
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpLogs, Name: req.Name, Owner: owner, Lines: req.Lines, Follow: req.Follow})
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpPolicies:
		// With a name, only that VM's policy: a list of every VM's
		// policy can outgrow one reply.
		return d.policyRead(uid, req.Name)
	case helperipc.OpNetwork:
		return helperipc.Response{Net: d.network(uid)}
	case helperipc.OpInfo:
		// The VM that is described is the one that the caller may manage.
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.canManage(uid, req.Name); err != nil {
			return fail(err)
		}
		resp := d.info(req.Name)
		if resp.Info != nil {
			resp.Info.Label = req.Name
			if sv, ok := d.saved().Get(req.Name); ok {
				if v, up := d.VMs.ByName(req.Name); !up || v.Owner == sv.Owner {
					resp.Info.Label = sv.DisplayLabel()
				}
			}
		}
		return resp
	case helperipc.OpNetActivity:
		return d.netActivity(uid, req)
	case helperipc.OpSSHLogin:
		// The helper compares the boot, so what runs when it answers is the
		// VM that the caller may manage.
		d.mu.Lock()
		defer d.mu.Unlock()
		if err := d.canManage(uid, req.Name); err != nil {
			return fail(err)
		}
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpSSHLogin, Name: req.Name, ExpectedInstance: req.ExpectedInstance})
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpPeerIdentity:
		if !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpPeerIdentity}) {
			return fail(errors.New("daemon: peer-identity accepts no fields"))
		}
		r, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpPeerIdentity})
		if err != nil {
			return fail(err)
		}
		if r.Error != "" || r.PeerIdentity == nil {
			return helperipc.Response{Error: r.Error}
		}
		// Only the public key is passed on.
		return helperipc.Response{PeerIdentity: &helperipc.RouterIdentity{Public: r.PeerIdentity.Public}}
	case helperipc.OpPeerRefresh:
		if !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpPeerRefresh}) {
			return fail(errors.New("peer-refresh accepts no fields"))
		}
		if d.PeerRefresh == nil {
			return fail(errors.New("peers are not enabled on this host"))
		}
		if err := d.PeerRefresh(); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpPeerSSHKey:
		if !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpPeerSSHKey}) {
			return fail(errors.New("daemon: peer-ssh-key accepts no fields"))
		}
		if d.PeerSSHKey == nil {
			return fail(errors.New("peers are not enabled on this host (the daemon needs -peers)"))
		}
		key, err := d.PeerSSHKey()
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{PeerSSHKey: key}
	case helperipc.OpPeerStatus:
		if !reflect.DeepEqual(req, helperipc.Request{Op: req.Op}) {
			return fail(errors.New("peer status takes no arguments"))
		}
		if d.PeerPing == nil {
			return helperipc.Response{Log: "disabled"}
		}
		return helperipc.Response{Log: "enabled"}
	case helperipc.OpPeerPing:
		if req.Name == "" || !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpPeerPing, Name: req.Name}) {
			return fail(errors.New("daemon: peer-ping takes a peer name"))
		}
		if d.PeerPing == nil {
			return fail(errors.New("peers are not enabled on this host (the daemon needs -peers)"))
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		host, err := d.PeerPing(ctx, req.Name)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Log: host}
	case helperipc.OpAttest:
		d.mu.Lock()
		err := d.canManage(uid, req.Name)
		v, ok := d.VMs.ByName(req.Name)
		d.mu.Unlock()
		if err != nil {
			return fail(err)
		}
		if d.Attest == nil {
			return fail(errors.New("daemon: attestation unavailable"))
		}
		if !ok {
			return fail(fmt.Errorf("%s is not running", req.Name))
		}
		// The guest answers in its own time, so no lock is held. The boot is
		// named, and only its key can make a quote that passes. What the host
		// started is asked for the same boot, because the installed image and
		// the selected kernel can be newer.
		booted, up, err := d.helperVM(req.Name)
		if err != nil {
			return fail(err)
		}
		if !up || booted.Instance != v.Instance {
			return fail(fmt.Errorf("%s stopped or restarted", req.Name))
		}
		a, err := d.Attest(req.Name, v.Instance)
		if err != nil {
			return fail(err)
		}
		if a != nil {
			a.Instance = v.Instance
			a.Image, a.Manifest, a.KernelSHA256 = booted.Image, booted.Manifest, booted.KernelSHA256
			if p := v.Pol(); p != nil {
				a.Policy, a.KernelKind = p.Hash(), p.Boot.Kernel
			}
		}
		return helperipc.Response{Attest: a}
	case helperipc.OpGPUs:
		resp, err := d.Helper.Do(helperipc.Request{Op: req.Op})
		if err != nil {
			return fail(err)
		}
		return *resp
	case helperipc.OpList, helperipc.OpPreflight:
		// Rebuild the request so only the helper's fields reach it.
		if req.Op == helperipc.OpList {
			d.mu.Lock()
		}
		resp, err := d.Helper.Do(helperipc.Request{Op: req.Op, Devices: req.Devices})
		if req.Op == helperipc.OpList {
			// An inventory collected before a start must not evict the new VM.
			if err == nil && resp.Error == "" {
				d.VMs.Sync(resp.VMs)
			}
			d.mu.Unlock()
		}
		if err != nil {
			return fail(err)
		}
		if req.Op == helperipc.OpList && resp.Error == "" {
			d.VMs.annotate(resp.VMs, d.NoInspect)
			d.annotateRecovery(resp.VMs)
			d.addHealth(resp.VMs, time.Now())
			// Agent identities and the ports that a policy opens to this host
			// are restricted to the VM's owner (or root), as for a stopped VM.
			// The health counters stay visible to everyone.
			if uid != 0 && !d.NoOwners {
				for i := range resp.VMs {
					v := &resp.VMs[i]
					if v.OwnerUID == nil || *v.OwnerUID != uid {
						v.ExecState, v.HostPorts = "", nil
						if v.Stats == nil {
							continue
						}
						stats := *v.Stats
						stats.AgentBuild = nil
						stats.ExecReady = nil
						v.Stats = &stats
					}
				}
			}
			if req.All {
				resp.VMs = d.addStopped(uid, resp.VMs)
			}
			d.addLabels(uid, resp.VMs)
		}
		return *resp
	}
	return fail(fmt.Errorf("daemon: unknown op %q", req.Op))
}

// addLabels fills in each row's label: the saved label for the VM's owner
// and root, the hostname for everyone else, so a label never shows to
// another user.
func (d *Daemon) addLabels(uid int, vms []helperipc.VMInfo) {
	for i := range vms {
		v := &vms[i]
		v.Label = v.Name
		sv, ok := d.saved().Get(v.Name)
		if !ok {
			continue
		}
		owner := sv.Owner
		if v.OwnerUID != nil && *v.OwnerUID != owner {
			continue // a running VM that is not the saved one
		}
		if d.NoOwners || uid == 0 || owner == uid {
			v.Label, v.Definition = sv.DisplayLabel(), sv.Definition
		}
	}
}

// secureFor decides whether a VM gets a secure channel: on by default, off if
// its policy opts out or the host does, and an error if the policy requires
// it but the host opted out.
func (d *Daemon) secureFor(p *policy.Policy) (bool, error) {
	switch {
	case p.Network.SecureChannel == policy.SecureOff:
		d.Log.Warn("vm opts out of the secure channel (network.secure_channel is off_insecure)", "name", p.Name)
		return false, nil
	case d.ID != nil:
		return true, nil
	case p.Network.SecureChannel == policy.SecureRequired:
		return false, fmt.Errorf("policy %q requires a secure channel, but the daemon runs with -insecure-no-secure-channel", p.Name)
	}
	return false, nil
}

// Watch keeps the registry in step with the helper, so a VM that exits by
// itself stops being routable within one interval.
func (d *Daemon) Watch(every time.Duration, stop <-chan struct{}) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-stop:
			return
		case <-t.C:
		}
		d.mu.Lock()
		resp, err := d.Helper.Do(helperipc.Request{Op: helperipc.OpList})
		if err == nil && resp.Error == "" {
			d.VMs.Sync(resp.VMs)
			d.forgetExited(resp.VMs)
		} else {
			d.Log.Warn("helper list failed", "err", err)
		}
		d.mu.Unlock()
	}
}

// forgetExited drops VMs started with -rm that are no longer running. Call
// with d.mu held.
func (d *Daemon) forgetExited(running []helperipc.VMInfo) {
	up := map[string]bool{}
	for _, v := range running {
		up[v.Name] = true
	}
	for _, sv := range d.saved().List() {
		reboot := d.guestReboots[sv.Name]
		if sv.Forget && !up[sv.Name] && (reboot.instance == "" || reboot.instance != sv.Instance) {
			d.dropForgotten(sv.Name)
		}
	}
}

// ServeCLI serves the CLI socket.
func (d *Daemon) ServeCLI(path string) error {
	os.Remove(path)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	l, err := net.Listen("unix", path)
	if err != nil {
		return err
	}
	defer l.Close()
	// World-connectable; SO_PEERCRED decides who may use it.
	if err := os.Chmod(path, 0o666); err != nil {
		return err
	}
	// systemctl start and restart return once the CLI can connect.
	if err := sdnotify.Ready(); err != nil {
		d.Log.Warn("could not tell systemd that the daemon is ready", "err", err)
	}
	var open slots
	rejected := make(chan struct{}, 16)
	for {
		c, err := accept.Next(l, func(err error) {
			d.Log.Warn("could not accept a CLI connection. Trying again", "err", err)
		})
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}
		conn := c.(*net.UnixConn)
		uid, err := helperipc.PeerUID(conn)
		if err != nil {
			conn.Close()
			continue
		}
		if uid != 0 && (d.Users == nil || !d.Users.Allowed(uid)) {
			select {
			case rejected <- struct{}{}:
				go func() {
					defer func() { <-rejected }()
					d.refuse(conn, uid)
				}()
			default:
				conn.Close()
			}
			continue
		}
		free, ok := open.take(uid, false)
		if !ok {
			conn.Close()
			continue
		}
		go func() {
			defer free()
			d.handle(conn, uid, func() (func(), bool) {
				release, ok := open.take(uid, true)
				if ok {
					free()
				}
				return release, ok
			})
		}()
	}
}

// refuse answers a user who may not use the CLI socket.
func (d *Daemon) refuse(c *net.UnixConn, uid int) {
	defer c.Close()
	d.Log.Warn("rejected CLI connection", "uid", uid)
	c.SetDeadline(time.Now().Add(time.Second))
	// Clients write first. Drain their bounded request before answering so
	// closing the socket does not replace the denial with a broken pipe.
	if proto.DiscardMax(c, helperipc.MaxFrame) == nil {
		proto.WriteMax(c, TypeResponse, helperipc.Response{Error: ErrCLIUserDenied.Error()}, helperipc.MaxFrame)
	}
}

var errTooManyStreams = errors.New("too many open forwards, commands, consoles and backups. Close some and try again")

// handle serves one connection. stream turns its slot for a call into one for
// a stream.
func (d *Daemon) handle(c *net.UnixConn, uid int, stream func() (func(), bool)) {
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var req helperipc.Request
	if err := proto.ReadMax(c, TypeRequest, &req, helperipc.MaxFrame); err != nil {
		return
	}
	defer clear(req.BackupIdentity)
	if (req.BackupRecipient != "" || len(req.BackupIdentity) > 0) && req.Op != helperipc.OpVaultBackup && req.Op != helperipc.OpVaultRestore {
		proto.WriteMax(c, TypeResponse, helperipc.Response{Error: "unexpected vault backup fields"}, helperipc.MaxFrame)
		return
	}
	var serve func(net.Conn, int, helperipc.Request)
	switch req.Op {
	case helperipc.OpForward, helperipc.OpForwardCheck, helperipc.OpForwardBound:
		serve = d.forward
	case helperipc.OpExec:
		serve = d.exec
	case helperipc.OpConsole:
		serve = d.console
	case helperipc.OpPeerBridge:
		serve = d.peerBridge
	case helperipc.OpVaultBackup, helperipc.OpVaultRestore:
		serve = d.vaultStream
	}
	if serve != nil {
		release, ok := stream()
		if !ok {
			proto.WriteMax(c, TypeResponse, helperipc.Response{Error: errTooManyStreams.Error()}, helperipc.MaxFrame)
			return
		}
		defer release()
		serve(c, uid, req)
		return
	}
	c.SetDeadline(time.Now().Add(4 * time.Minute))
	resp := d.DoAs(uid, req)
	if err := proto.WriteMax(c, TypeResponse, resp, helperipc.MaxFrame); err != nil {
		writeTooLarge(d.Log, c, req.Op, err)
	}
}

// writeTooLarge answers a request whose reply did not fit in one frame with
// a short error, so the client gets a reason instead of a closed
// connection, and logs the operation and the error, never the reply.
func writeTooLarge(log *slog.Logger, c io.Writer, op string, err error) {
	if !errors.Is(err, proto.ErrTooLarge) {
		return // the connection itself failed: nothing more can be sent
	}
	log.Warn("reply too large for one frame", "op", op, "err", err)
	msg := fmt.Sprintf("the reply to %s is too large for one message (%v). Ask for less, such as one VM", op, err)
	proto.WriteMax(c, TypeResponse, helperipc.Response{Error: msg}, helperipc.MaxFrame)
}

// forward turns this connection into a stream to a port in a VM. Only uids
// allowed to use the CLI get here, and the router applies the VM's policy.
func (d *Daemon) forward(c net.Conn, uid int, req helperipc.Request) {
	c.SetDeadline(time.Time{})
	// The owner check and the boot it was made for belong together.
	d.mu.Lock()
	unlock := sync.OnceFunc(d.mu.Unlock)
	defer unlock()
	probe := req.Op == helperipc.OpForwardCheck
	respond := func(code, detail string) error {
		unlock()
		resp := helperipc.Response{Error: detail}
		if probe {
			resp.ForwardCode = code
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		defer c.SetWriteDeadline(time.Time{})
		return proto.WriteMax(c, TypeResponse, resp, helperipc.MaxFrame)
	}
	if err := d.canManage(uid, req.Name); err != nil {
		respond(proto.CodeDenied, err.Error())
		return
	}
	reply := func(code string) error {
		if code == proto.CodeOK {
			return respond(code, "")
		}
		return respond(code, "forward to "+req.Name+": "+code)
	}
	if d.Forward == nil {
		reply(proto.CodeConnectFailed)
		return
	}
	bound := req.Op == helperipc.OpForwardBound
	if bound != (req.ExpectedInstance != "") {
		// A plain forward never carries a boot it would ignore, and a bound
		// one always names its boot.
		respond(proto.CodeBadRequest, "forward to "+req.Name+": "+proto.CodeBadRequest)
		return
	}
	instance, err := d.streamInstance(req.Name)
	if bound && (err != nil || instance == "" || instance != req.ExpectedInstance) {
		reply(proto.CodeInstanceChanged)
		return
	}
	if err != nil {
		reply(proto.CodeDenied)
		return
	}
	if instance != "" {
		// The router opens the stream to this boot only, and a guest that
		// does not answer must not hold up everyone's starts and stops.
		unlock()
	}
	d.Forward(c, req.Name, instance, req.Port, probe, reply)
}

// exec turns this connection into a session with the guest agent of a VM:
// commands and file copies. Only the VM's owner (or root) may ask, and the
// router applies the VM's policy (host_exec).
func (d *Daemon) exec(c net.Conn, uid int, req helperipc.Request) {
	c.SetDeadline(time.Time{})
	// The owner check and the boot it was made for belong together.
	d.mu.Lock()
	unlock := sync.OnceFunc(d.mu.Unlock)
	defer unlock()
	reply := func(code, msg string) error {
		unlock()
		var resp helperipc.Response
		if req.Exec != nil && req.Exec.Kind == proto.ExecCheck {
			resp.ExecCode = code
		}
		if code == proto.CodeUnsupported {
			// Only the agent's own refusal of a request kind it does not
			// know gets this code; its words are not shown.
			msg = "the guest agent is older than this host and cannot run this request. Rebuild the image with the current guest agent"
		}
		if code != proto.CodeOK {
			resp.Error = "exec in " + req.Name + ": " + code
			if msg != "" {
				resp.Error = "exec in " + req.Name + ": " + msg
			}
		}
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		defer c.SetWriteDeadline(time.Time{})
		return proto.WriteMax(c, TypeResponse, resp, helperipc.MaxFrame)
	}
	if err := d.canManage(uid, req.Name); err != nil {
		reply(proto.CodeDenied, err.Error())
		return
	}
	if req.Exec == nil || d.Exec == nil {
		reply(proto.CodeBadRequest, "no command")
		return
	}
	d.Log.Info("exec", "name", req.Name, "uid", uid)
	instance, err := d.streamInstance(req.Name)
	switch {
	case errors.Is(err, errNotRunning) || err == nil && req.ExpectedInstance != "" && instance == "":
		reply(proto.CodeStopped, "the VM is not running")
		return
	case err != nil:
		reply(proto.CodeInstanceChanged, "the VM instance cannot be confirmed")
		return
	case req.ExpectedInstance != "" && req.ExpectedInstance != instance:
		reply(proto.CodeInstanceChanged, "another boot of the VM replaced the one requested")
		return
	}
	if instance != "" {
		unlock() // as in forward
	}
	d.Exec(c, req.Name, instance, *req.Exec, reply)
}

// errNotRunning: the helper reports that the VM is not running.
var errNotRunning = errors.New("not running")

// StillRunning reports whether the helper still runs exactly this boot of v.
// The router asks after it dialed a VM without a secure channel, where only the
// CID names the VM: a boot that runs before and after the dial held its CID
// all along.
func (d *Daemon) StillRunning(v *router.VM) bool {
	live, running, err := d.helperVM(v.Name)
	return err == nil && running && v.Instance != "" && live.Instance == v.Instance && live.CID == v.CID
}

// streamInstance returns the boot that the helper confirms for name. The caller
// holds the lifecycle lock.
func (d *Daemon) streamInstance(name string) (string, error) {
	target, ok := d.VMs.ByName(name)
	if !ok || target.Instance == "" {
		return "", nil
	}
	live, running, err := d.helperVM(name)
	if err != nil {
		return "", err
	}
	if !running {
		return "", fmt.Errorf("%s is %w", name, errNotRunning)
	}
	if live.Instance != target.Instance || live.CID != target.CID ||
		live.OwnerUID == nil || *live.OwnerUID != target.Owner {
		return "", fmt.Errorf("%s changed or is no longer running", name)
	}
	return target.Instance, nil
}

// console joins this connection to the serial console of a VM. Only the VM's
// owner (or root) may type into it; the helper allows one client at a time.
func (d *Daemon) console(c net.Conn, uid int, req helperipc.Request) {
	fail := func(err error) {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		proto.WriteMax(c, TypeResponse, helperipc.Response{Error: err.Error()}, helperipc.MaxFrame)
	}
	d.mu.Lock()
	unlock := sync.OnceFunc(d.mu.Unlock)
	defer unlock()
	if err := d.canManage(uid, req.Name); err != nil {
		unlock()
		fail(err)
		return
	}
	instance, err := d.streamInstance(req.Name)
	if err != nil {
		unlock()
		fail(err)
		return
	}
	st, ok := d.Helper.(Streamer)
	if !ok {
		unlock()
		fail(errors.New("this helper cannot open a console"))
		return
	}
	if instance != "" {
		unlock() // the helper checks the boot again
	}
	// Rebuild the request so only the console fields reach the helper.
	g, err := st.Open(helperipc.Request{Op: helperipc.OpConsole, Name: req.Name, ExpectedInstance: instance})
	unlock()
	if err != nil {
		fail(err)
		return
	}
	defer g.Close()
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteMax(c, TypeResponse, helperipc.Response{}, helperipc.MaxFrame); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	d.Log.Info("console opened", "name", req.Name, "uid", uid)
	defer d.Log.Info("console closed", "name", req.Name, "uid", uid)
	done := make(chan struct{}, 2)
	cp := func(dst, src net.Conn) {
		io.Copy(dst, src)
		done <- struct{}{}
	}
	go cp(g, c)
	go cp(c, g)
	<-done
}

// peerBridge turns the connection into the server end of a peer link. The user
// on this end is whoever the ssh login ran as, so the CLI socket's allowed
// users decide who may carry a link; the paired host's pinned key decides the
// rest.
func (d *Daemon) peerBridge(c net.Conn, uid int, req helperipc.Request) {
	fail := func(err error) {
		c.SetWriteDeadline(time.Now().Add(5 * time.Second))
		proto.WriteMax(c, TypeResponse, helperipc.Response{Error: err.Error()}, helperipc.MaxFrame)
	}
	if !reflect.DeepEqual(req, helperipc.Request{Op: helperipc.OpPeerBridge}) {
		fail(errors.New("daemon: peer-bridge accepts no fields"))
		return
	}
	if d.PeerBridge == nil {
		fail(errors.New("peers are not enabled on this host (the daemon needs -peers)"))
		return
	}
	c.SetWriteDeadline(time.Now().Add(5 * time.Second))
	if err := proto.WriteMax(c, TypeResponse, helperipc.Response{}, helperipc.MaxFrame); err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	d.PeerBridge(c)
}

// Call sends one CLI request to the daemon.
func Call(socket string, req helperipc.Request) (*helperipc.Response, error) {
	c, err := net.DialTimeout("unix", socket, 5*time.Second)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return call(c, req, time.Now().Add(5*time.Minute))
}

// CallTimeout bounds the entire request, including the dial.
func CallTimeout(socket string, req helperipc.Request, timeout time.Duration) (*helperipc.Response, error) {
	deadline := time.Now().Add(timeout)
	c, err := net.DialTimeout("unix", socket, timeout)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	return call(c, req, deadline)
}

func call(c net.Conn, req helperipc.Request, deadline time.Time) (*helperipc.Response, error) {
	if err := c.SetDeadline(deadline); err != nil {
		return nil, err
	}
	if err := proto.WriteMax(c, TypeRequest, req, helperipc.MaxFrame); err != nil {
		return nil, err
	}
	var resp helperipc.Response
	if err := ReadCLIResponse(c, &resp); err != nil {
		return nil, err
	}
	resp.Error = helperipc.PlainError(resp.Error)
	return &resp, nil
}

// ReadCLIResponse is shared by one-shot and streaming CLI calls.
func ReadCLIResponse(r io.Reader, resp *helperipc.Response) error {
	if err := proto.ReadMax(r, TypeResponse, resp, helperipc.MaxFrame); err != nil {
		return err
	}
	if resp.Error == ErrCLIUserDenied.Error() {
		return ErrCLIUserDenied
	}
	return nil
}
