// Package helper is the privileged half of Scuro. It runs as root, accepts
// requests only from the daemon's uid over a unix socket, and does the few
// things that need root: GPU preflight and VFIO binding, cgroup setup, and
// launching QEMU as a per-VM unprivileged user.
//
// The helper trusts nothing in a request. It parses the policy itself,
// resolves images by name inside its own images directory, chooses every
// path, uid and vsock CID itself, and builds QEMU's argv through the vm
// package's validated builder.
package helper

import (
	"cmp"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"scuro/internal/accept"
	"scuro/internal/buildinfo"
	"scuro/internal/channelkey"
	"scuro/internal/chansec"
	"scuro/internal/fit"
	"scuro/internal/gpu"
	"scuro/internal/helperipc"
	"scuro/internal/imagework"
	"scuro/internal/limits"
	"scuro/internal/peer"
	"scuro/internal/policy"
	"scuro/internal/proto"
	"scuro/internal/sdnotify"
	"scuro/internal/trust"
)

// Config is the helper's own configuration, set by flags in its service
// unit, never by requests.
type Config struct {
	Socket    string
	DaemonUID int    // the only uid allowed to connect
	QEMU      string // absolute path to the program that vm.QEMU names
	ImagesDir string // root-owned, e.g. /var/lib/scuro/images
	// VolumesDir holds signed read-only data volumes. Root-owned like the images.
	VolumesDir string
	// SignedKernel returns the host's selected signed kernel of a kind
	// ("cpu" or "gpu") after rechecking its signature and bytes: the kernel
	// file and its SHA-256 (hex). A policy's boot.kernel uses it. Nil: no
	// kernel store, and such policies are refused.
	SignedKernel func(kind string) (path, sha256 string, err error)
	// RetainedKernel verifies a signed generation by the bytes measured by a vault.
	RetainedKernel func(kind, sha256 string) (path string, err error)
	// ImageKeysDir holds the trusted image signing keys (*.pub), e.g.
	// /etc/scuro/image-keys. Root-owned like the images.
	ImageKeysDir string
	// MinReleaseDir records, per image name, the newest release this host
	// has used (rollback protection), e.g. /var/lib/scuro/min-release.
	MinReleaseDir string
	// AllowImageRollback turns rollback protection off for every workload
	// whose policy does not require it. Insecure; labelled as such.
	AllowImageRollback bool
	// VRAMDirtyDir holds one mark per GPU whose memory may still hold a
	// VM's data (VRAM wipe), e.g. /var/lib/scuro/vram-dirty. It must survive
	// a helper restart.
	VRAMDirtyDir string
	// Fit samples capacity before a start. Nil skips the early capacity check.
	Fit func() fit.Host
	// LimitsFile holds the limits for all VMs together (package limits). It is
	// read at each start. "": no limits.
	LimitsFile string
	// HandedDir holds one root-owned file per card that was handed over to VMs
	// one at a time, e.g. /run/scuro-gpu-taken. Such a card stays on vfio-pci
	// when its VM ends. Empty: no card is.
	HandedDir string
	// AllowNoVRAMWipe turns the GPU memory wipe off for every VM whose
	// policy does not require it. Insecure; labelled as such.
	AllowNoVRAMWipe bool
	// NoScratchEncryption leaves scratch disks unencrypted for every
	// workload whose policy does not require encryption. Insecure; labelled
	// as such.
	NoScratchEncryption bool
	// Swtpm is the absolute path to swtpm, or "" when the host has none.
	Swtpm string
	// NoTPM gives no VM a virtual TPM unless its policy requires one.
	NoTPM    bool
	StateDir string // per-VM scratch disks, e.g. /var/lib/scuro/vms
	// PeerKeyPath is the root-only file holding this host's peer identity key
	// (docs/peers.md), made on first start. "": no peer identity.
	PeerKeyPath string
	// PeersDir holds peers.json, which only root changes, and the public identity that the helper writes,
	// read by the daemon/CLI. "": cross-host certificates/publication disabled.
	PeersDir string
	// VaultDir holds the persistent vault disks (docs/storage.md), e.g.
	// /var/lib/scuro/vaults. They survive VM stops.
	VaultDir string
	// DiskDir holds the own disks of VMs started from imported disk images
	// (docs/import.md), e.g. /var/lib/scuro/disks. They survive VM stops.
	DiskDir string
	// OVMFCode and OVMFVars are the host's UEFI firmware and its empty
	// variable store, for imported images that boot with UEFI. Empty: UEFI
	// images do not start.
	OVMFCode, OVMFVars string
	RunDir             string // per-VM sockets, e.g. /run/scuro/vms
	LogDir             string // console logs, e.g. /var/log/scuro
	UIDBase            int    // per-VM uids are UIDBase..UIDBase+MaxVMs-1
	KVMGid             int    // group that owns /dev/kvm
	DevKVM             string // "/dev/kvm"
	MaxVMs             int
	CIDBase            uint32 // vsock CIDs are CIDBase..CIDBase+MaxVMs-1
	Sysfs              gpu.Sysfs
	CgroupRoot         string // "/sys/fs/cgroup"
	DevVFIO            string // "/dev/vfio"
	DevVsock           string // "/dev/vhost-vsock"
	// TrustCallerOwnedFiles accepts image, key, volume and state files owned
	// by the user running the helper instead of requiring root ownership.
	// The zero value is the strict setting; unit tests, which do not run as
	// root, set it.
	TrustCallerOwnedFiles bool
	// SandboxQEMU runs QEMU in its own mount, PID and IPC namespaces with
	// only its own files visible (package sandbox). On by default; the
	// -insecure-no-qemu-sandbox flag turns it off.
	SandboxQEMU bool
	// SandboxRoot is the empty directory each sandbox mounts its root on,
	// inside its own mount namespace, e.g. /run/scuro-helper/sandbox-root.
	SandboxRoot string
}

// running is one VM. Server.mu guards the fields that others read while start
// is still filling them in: info, ready, console, vault, trustKey, e2eKey.
type running struct {
	runtime  []byte     // daemon recovery record, bound to this live helper instance
	trustKey string     // router public key actually supplied to this guest
	qmpMu    sync.Mutex // pause/resume keeps this reservation and socket identity stable

	imagePin     *imagework.Dir // leased native artifacts, retained when a vault needs them
	dropVault    string         // this VM's vault, when it is deleted after the VM stops
	imageDigest  string         // authenticated manifest of the booted native generation
	rollbackMode string         // rollback policy used for the booted generation
	ownerLogin   bool           // this authenticated boot makes the owner's account
	info         helperipc.VMInfo
	resources    limits.Limits // what its policy gives to the guest
	slot         int
	uid          int  // the VM's host uid
	ready        bool // the start finished; until then nothing may command the VM
	qemu         *qemuProcess
	cg           *cgroup
	qmp          string
	scratch      string
	vault        *vaultPlan
	disk         *diskPlan
	runDir       string
	vfio         []string // /dev/vfio/N nodes we chowned
	console      string   // console log path (the guest writes it)
	// consoleSock is the unix socket QEMU serves the serial console on, or
	// empty when the VM's console is only the log. consoleBusy is true while a
	// client is attached.
	consoleSock string
	consoleBusy bool
	done        chan struct{}
	// e2eKey is the public key of the VM's end-to-end identity, or nil when it
	// has none. The helper vouches for it to paired hosts (peer-endorse).
	e2eKey channelkey.PublicKey
}

// Server is the helper.
type Server struct {
	cfg         Config
	log         *slog.Logger
	cgParent    string
	uidGuardDir string

	// imageWorkMu precedes mu; cleanup must not hold mu during filesystem walks.
	imageWorkMu sync.Mutex
	// pinUse is held for reading while a start finds the build of a vault and
	// links it, and for writing while a pin that is there twice goes away.
	pinUse sync.RWMutex
	mu     sync.Mutex
	vms    map[string]*running
	slots  []bool
	holds  map[string]string
	gpus   map[string]string // PCI address -> VM name
	// consoles names, for each VM name, the boot that wrote the console log
	// there. It outlives the boot, so that its last text can still be read.
	consoles map[string]consoleBoot

	// peerCA signs each VM's end-to-end identity. It exists only in this
	// process's memory: the daemon and router never see it.
	peerCA *chansec.PeerCA
	// routerKey is the router's identity (nil if it could not be made). The
	// daemon asks for its public half and has handshakes signed with it.
	routerKey *chansec.RouterKey
	// peerKey is the long-lived key paired hosts pin; nil without PeerKeyPath.
	peerKey    *chansec.RouterKey
	peerKeyErr error // safe to report over the helper's authenticated socket

	// diskOK remembers imported disks already checked against their signed
	// hash (see verifyDisk). Guarded by mu.
	diskOK map[string]verifiedDisk
	// kernelOK remembers SHA-256 and version of immutable root-owned kernel
	// files keyed by file identity (dev, ino, size, mtime, ctime).
	kernelOKMu    sync.Mutex
	kernelOK      map[string]verifiedKernel
	offlineVaults map[string]bool // immutable after startup ownership scan
	vaultBusy     map[string]bool // stopped vault operations, guarded by mu
	vaultRestorer map[string]int  // owner of each restore in vaultBusy, guarded by mu
}

// New prepares the helper: raises RLIMIT_MEMLOCK (VFIO pins guest RAM;
// QEMU inherits the limit, memory itself is capped by the VM's cgroup) and
// sets up cgroup delegation.
func New(cfg Config, log *slog.Logger) (*Server, error) {
	if cfg.MaxVMs < 1 || cfg.UIDBase < 1000 || cfg.CIDBase < 3 {
		return nil, errors.New("helper: bad config: need MaxVMs>=1, UIDBase>=1000, CIDBase>=3")
	}
	if !filepath.IsAbs(cfg.MinReleaseDir) {
		return nil, errors.New("helper: bad config: -min-release must be an absolute path")
	}
	if cfg.VaultDir != "" && !filepath.IsAbs(cfg.VaultDir) {
		return nil, errors.New("helper: bad config: -vaults must be an absolute path")
	}
	if cfg.DiskDir != "" && !filepath.IsAbs(cfg.DiskDir) {
		return nil, errors.New("helper: bad config: -disks must be an absolute path")
	}
	if !filepath.IsAbs(cfg.VRAMDirtyDir) {
		return nil, errors.New("helper: bad config: -vram-dirty must be an absolute path")
	}
	if cfg.requireRoot() {
		if err := trust.CheckProgram(cfg.QEMU, 0); err != nil {
			return nil, fmt.Errorf("helper: qemu %s is not trustworthy: %w", cfg.QEMU, err)
		}
		// Whoever can rename a directory above one of these can put another
		// one in its place.
		for _, dir := range []string{cfg.ImagesDir, cfg.VolumesDir, cfg.ImageKeysDir, cfg.MinReleaseDir, cfg.VRAMDirtyDir, cfg.StateDir, cfg.VaultDir, cfg.DiskDir} {
			if dir == "" {
				continue
			}
			if err := trust.CheckDir(dir, 0); err != nil {
				return nil, fmt.Errorf("helper: %s is not trustworthy: %w", dir, err)
			}
		}
	}
	if cfg.SandboxQEMU {
		// The sandbox shows QEMU only the host's /usr, so QEMU must live there.
		if !strings.HasPrefix(cfg.QEMU, "/usr/") {
			return nil, fmt.Errorf("helper: qemu %s must be under /usr to run in the QEMU sandbox (or use -insecure-no-qemu-sandbox)", cfg.QEMU)
		}
		if err := os.MkdirAll(cfg.SandboxRoot, 0o700); err != nil {
			return nil, err
		}
		if err := os.Chmod(cfg.SandboxRoot, 0o700); err != nil {
			return nil, err
		}
	} else {
		log.Warn("QEMU sandbox is OFF (-insecure-no-qemu-sandbox): a QEMU escape can read the host filesystem")
	}
	inf := syscall.Rlimit{Cur: ^uint64(0), Max: ^uint64(0)}
	if err := syscall.Setrlimit(8 /* RLIMIT_MEMLOCK */, &inf); err != nil {
		return nil, fmt.Errorf("helper: raising RLIMIT_MEMLOCK: %w", err)
	}
	// VMs never outlive the helper (Pdeathsig), so any per-VM state left
	// on disk is from a previous run and is stale.
	if err := errors.Join(os.RemoveAll(cfg.StateDir), os.RemoveAll(cfg.RunDir)); err != nil {
		return nil, err
	}
	sweepVaultStaging(cfg.VaultDir, log)
	parent, err := setupDelegation(cfg.CgroupRoot)
	if err != nil {
		return nil, err
	}
	server := newServer(cfg, log, parent)
	server.uidGuardDir = filepath.Join(filepath.Dir(cfg.VRAMDirtyDir), "vm-uid-guards")
	if err := server.loadUIDGuards(); err != nil {
		return nil, err
	}
	if err := server.guardUnrecordedOwnership(); err != nil {
		return nil, fmt.Errorf("check VM-owned files without a guard record: %w", err)
	}
	server.recordMovedVaults()
	return server, nil
}

func newServer(cfg Config, log *slog.Logger, cgParent string) *Server {
	ca, err := chansec.NewPeerCA()
	if err != nil {
		// crypto/rand does not fail on Linux; if it ever did, no VM could
		// start end to end, and Issue reports that per VM.
		log.Error("cannot make the end-to-end CA key", "err", err)
	}
	rk, err := chansec.NewRouterKey("router.scuro")
	if err != nil {
		log.Error("cannot make the router key", "err", err)
	}
	var pk *chansec.RouterKey
	peerKeyErr := errors.New("helper: peer identity is disabled")
	if cfg.PeerKeyPath != "" {
		if pk, err = chansec.LoadOrCreateKey(cfg.PeerKeyPath, "peer.scuro"); err != nil {
			log.Error("cannot load the peer identity key; peers stay off", "path", cfg.PeerKeyPath, "err", err)
			peerKeyErr = errors.New("helper: cannot load the peer identity key")
			pk = nil
		}
	}
	if pk != nil && cfg.PeersDir != "" {
		if err := peer.PublishIdentity(cfg.PeersDir, pk.Public); err != nil {
			log.Error("cannot publish peer public identity; peers stay off", "err", err)
			peerKeyErr = errors.New("helper: cannot publish the peer public identity")
			pk = nil
		}
	}

	return &Server{
		peerKey: pk, peerKeyErr: peerKeyErr,
		cfg: cfg, log: log, cgParent: cgParent,
		vms: map[string]*running{}, slots: make([]bool, cfg.MaxVMs), gpus: map[string]string{}, holds: map[string]string{},
		consoles: map[string]consoleBoot{},
		peerCA:   ca, routerKey: rk,
	}
}

// writePeerDisk issues the VM's end-to-end identity and writes it where only
// the VM's QEMU (uid) can read it. The file is on the run directory's tmpfs
// and goes when the VM stops.
func (s *Server) writePeerDisk(path, name string, uid int) (channelkey.PublicKey, error) {
	if s.peerCA == nil {
		return nil, errors.New("helper: no end-to-end CA key")
	}
	disk, err := s.peerCA.Issue(name)
	if err != nil {
		return nil, err
	}
	defer disk.Destroy()
	pub, err := chansec.PeerDiskPublic(disk.Bytes())
	if err != nil {
		return nil, err
	}
	if err := createOwned(path, uid, 0); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(disk.Bytes())
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Chmod(path, 0o400)
	}
	if err != nil {
		return nil, err
	}
	return pub, nil
}

// Serve listens on cfg.Socket until the listener fails.
func (s *Server) Serve() error {
	os.Remove(s.cfg.Socket)
	if err := os.MkdirAll(filepath.Dir(s.cfg.Socket), 0o755); err != nil {
		return err
	}
	// Only root and the daemon's uid can even open the socket, from its first
	// moment; SO_PEERCRED is still checked on every connection.
	mask := syscall.Umask(0o177)
	l, err := net.Listen("unix", s.cfg.Socket)
	syscall.Umask(mask)
	if err != nil {
		return err
	}
	defer l.Close()
	if err := os.Chown(s.cfg.Socket, s.cfg.DaemonUID, 0); err != nil {
		return err
	}
	if err := os.Chmod(s.cfg.Socket, 0o600); err != nil {
		return err
	}
	// systemd starts the daemon, which needs this socket, only after this.
	if err := sdnotify.Ready(); err != nil {
		s.log.Warn("could not tell systemd that the helper is ready", "err", err)
	}
	stop := make(chan struct{})
	defer close(stop)
	go s.limitLogs(stop)
	open := make(chan struct{}, maxConnections)
	for {
		c, err := accept.Next(l, func(err error) {
			s.log.Warn("could not accept a connection. Trying again", "err", err)
		})
		if err != nil {
			return err
		}
		select {
		case open <- struct{}{}:
			go func() {
				defer func() { <-open }()
				s.handle(c.(*net.UnixConn))
			}()
		default:
			s.log.Warn("too many open connections from the daemon")
			c.Close()
		}
	}
}

// maxConnections is well above what the daemon can ask for at once: its own
// calls and one console or vault stream per VM.
const maxConnections = 512

func (s *Server) handle(c *net.UnixConn) {
	defer c.Close()
	uid, err := helperipc.PeerUID(c)
	if err != nil || (uid != 0 && uid != s.cfg.DaemonUID) {
		s.log.Warn("rejected helper connection", "uid", uid, "err", err)
		return
	}
	c.SetDeadline(time.Now().Add(5 * time.Second))
	var req helperipc.Request
	if err := proto.ReadMax(c, helperipc.TypeRequest, &req, helperipc.MaxFrame); err != nil {
		s.log.Warn("bad helper request", "err", err)
		return
	}
	defer clear(req.BackupIdentity)
	if uid == 0 && req.Op == helperipc.OpVaultPlace && req.Placement != nil && reflect.DeepEqual(req, helperipc.Request{Op: req.Op, Placement: req.Placement}) {
		c.SetDeadline(time.Now().Add(24 * time.Hour))
		log, err := s.placeVault(*req.Placement)
		resp := helperipc.Response{Log: log}
		if err != nil {
			resp.Error = err.Error()
		}
		proto.WriteMax(c, helperipc.TypeResponse, resp, helperipc.MaxFrame)
		return
	}
	if uid != s.cfg.DaemonUID || req.Placement != nil {
		return
	}
	if req.Op == helperipc.OpConsole {
		s.serveConsole(c, req)
		return
	}
	if req.Op == helperipc.OpVaultBackup || req.Op == helperipc.OpVaultRestore {
		s.serveVault(c, req)
		return
	}
	// Starting and stopping can take a while (GPU rebinds, a large disk to
	// check, QEMU shutdown). Only the caller knows how long it waits.
	c.SetDeadline(time.Time{})
	resp := s.Do(req)
	c.SetWriteDeadline(time.Now().Add(10 * time.Second))
	if err := proto.WriteMax(c, helperipc.TypeResponse, resp, helperipc.MaxFrame); err != nil {
		s.log.Warn("could not answer a request", "op", req.Op, "err", err)
		s.undoUnseenStart(req, resp)
	}
}

// undoUnseenStart stops a VM whose start nobody learned of. The daemon gave up
// waiting and told its caller that the start failed, and it does not route for
// a VM that it does not know.
func (s *Server) undoUnseenStart(req helperipc.Request, resp helperipc.Response) {
	if req.Op != helperipc.OpStart || resp.Error != "" || len(resp.VMs) != 1 {
		return
	}
	name := resp.VMs[0].Name
	s.log.Warn("stopping a VM that started after the daemon gave up waiting", "name", name)
	if err := s.stop(name, resp.VMs[0].Instance); err != nil {
		s.log.Error("could not stop the VM", "name", name, "err", err)
	}
}

// requireRoot reports whether files the helper reads must be owned by root.
func (c Config) requireRoot() bool { return !c.TrustCallerOwnedFiles }

// Do runs one request. Exported for tests and for an in-process mode.
func (s *Server) Do(req helperipc.Request) helperipc.Response {
	fail := func(err error) helperipc.Response { return helperipc.Response{Error: err.Error()} }
	if err := helperipc.CheckHelperFields(req); err != nil {
		return fail(err)
	}
	switch req.Op {
	case helperipc.OpRuntimeSave, helperipc.OpRuntimeLoad:
		return s.runtimeRecord(req)
	case helperipc.OpImageRecover:
		return s.recoverImages(req.Image)
	case helperipc.OpImageReconcile:
		if !helperipc.ValidImageName(req.Image) {
			return fail(errors.New("helper: an interrupted update needs the name of one image"))
		}
		return s.reconcileImages(req.Image)
	case helperipc.OpBuildInfo:
		i := buildinfo.Current()
		return helperipc.Response{Build: &i}
	case helperipc.OpPreflight:
		if len(req.Devices) == 0 || len(req.Devices) > 8 {
			return fail(errors.New("helper: preflight needs 1-8 devices"))
		}
		for _, d := range req.Devices {
			if !policy.ValidPCIAddr(d) {
				return fail(fmt.Errorf("helper: bad PCI address %q", d))
			}
		}
		r := s.cfg.Sysfs.Preflight(req.Devices)
		return helperipc.Response{Problems: r.Problems}
	case helperipc.OpStartPlan:
		plan, err := s.startPlan(req)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{StartPlan: &plan}
	case helperipc.OpStart:
		info, err := s.start(req)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{VMs: []helperipc.VMInfo{info}}
	case helperipc.OpSSHLogin:
		s.mu.Lock()
		defer s.mu.Unlock()
		r := s.vms[req.Name]
		if r == nil || r.info.PID <= 0 || req.ExpectedInstance == "" || r.info.Instance != req.ExpectedInstance {
			return fail(errors.New("helper: SSH login requires the same running VM instance"))
		}
		if r.ownerLogin {
			return helperipc.Response{VMs: []helperipc.VMInfo{r.info}}
		}
		return helperipc.Response{}
	case helperipc.OpStop:
		if err := s.stop(req.Name, req.ExpectedInstance); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpPause, helperipc.OpResume:
		if err := s.setPausedInstance(req.Name, req.Op == helperipc.OpPause, req.ExpectedInstance); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpGPUs:
		return helperipc.Response{Cards: s.cards()}
	case helperipc.OpLimits:
		l, err := s.hostLimits()
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Limits: l}
	case helperipc.OpList:
		return helperipc.Response{VMs: s.list()}
	case helperipc.OpImageVerify:
		if !helperipc.ValidImageName(req.Name) {
			return fail(errors.New("expected one installed image name"))
		}
		img, err := s.verifyPublisher(req.Name)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{VerifiedImage: img}
	case helperipc.OpImages:
		return helperipc.Response{Images: s.images()}
	case helperipc.OpImageRemove:
		kept, err := s.removeImage(req.Name, req.ExpectedManifest)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{ImageKept: kept}
	case helperipc.OpImageSign:
		if err := s.updateImageSignature(req.Name, req.Manifest, req.Signature, req.PreserveManifest); err != nil {
			resp := fail(err)
			resp.ImageSignUnchanged = errors.As(err, new(imageUnchangedError))
			return resp
		}
		return helperipc.Response{}
	case helperipc.OpVaults:
		v, err := s.vaults(req.Owner)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Vaults: v}
	case helperipc.OpVaultRemove:
		if err := s.removeVault(req.Name, req.Owner, req.ExpectedVaultID); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpStorageNameCheck:
		if !policy.ValidName(req.Name) {
			return fail(errors.New("helper: storage name check requires exactly one VM name"))
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.vaultBusy[req.Name] {
			return fail(errors.New("helper: a vault operation uses this name"))
		}
		for _, dir := range []string{s.cfg.VaultDir, s.cfg.DiskDir} {
			if dir != "" {
				_, err := os.Lstat(filepath.Join(dir, req.Name))
				switch {
				case err == nil:
					return fail(errors.New("helper: " + helperipc.StorageKept))
				case !errors.Is(err, os.ErrNotExist):
					return fail(fmt.Errorf("helper: cannot check the storage of %s: %w", req.Name, err))
				}
			}
		}
		return helperipc.Response{}
	case helperipc.OpVaultShow:
		if err := helperipc.ValidateVaultRequest(req); err != nil {
			return fail(err)
		}
		v, err := s.vaultInfo(req.Name, req.Owner)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Vaults: []helperipc.VaultInfo{v}}
	case helperipc.OpDisks:
		if req.Name != "" {
			d, err := s.diskLookup(req.Name, req.Owner)
			if err != nil {
				return fail(err)
			}
			return helperipc.Response{Disks: d}
		}
		d, err := s.disks(req.Owner)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Disks: d}
	case helperipc.OpDiskRemove:
		if err := s.removeDisk(req.Name, req.Owner, req.ExpectedDiskID); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpPowerdown:
		if err := s.powerdown(req.Name, req.ExpectedInstance); err != nil {
			return fail(err)
		}
		return helperipc.Response{}
	case helperipc.OpRouterIdentity, helperipc.OpRouterSign:
		if s.routerKey == nil {
			return fail(errors.New("helper: no router key"))
		}
		if req.Op == helperipc.OpRouterIdentity {
			return helperipc.Response{RouterIdentity: &helperipc.RouterIdentity{Public: s.routerKey.Public, Cert: s.routerKey.Cert}}
		}
		sig, err := s.routerKey.Sign(req.SignMsg)
		if err != nil {
			s.log.Warn("refused to sign", "err", err)
			return fail(errors.New("helper: not a TLS 1.3 CertificateVerify input"))
		}
		return helperipc.Response{Signature: sig}
	case helperipc.OpPeerIdentity, helperipc.OpPeerSign:
		if s.peerKey == nil {
			if s.peerKeyErr != nil {
				return fail(s.peerKeyErr)
			}
			return fail(errors.New("helper: no peer identity key"))
		}
		if req.Op == helperipc.OpPeerIdentity {
			return helperipc.Response{PeerIdentity: &helperipc.RouterIdentity{Public: s.peerKey.Public, Cert: s.peerKey.Cert}}
		}
		sig, err := s.peerKey.Sign(req.SignMsg)
		if err != nil {
			s.log.Warn("refused to sign for the peer identity", "err", err)
			return fail(errors.New("helper: not a TLS 1.3 CertificateVerify input"))
		}
		return helperipc.Response{Signature: sig}
	case helperipc.OpPeerEndorse, helperipc.OpPeerCross:
		if req.Op == helperipc.OpPeerEndorse {
			e, err := s.endorseVM(req.Name, req.Peer)
			if err != nil {
				return fail(err)
			}
			return helperipc.Response{Endorsement: e}
		}
		cross, err := s.crossCert(req.Name, req.Endorsement)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Cross: cross}
	case helperipc.OpLogs:
		lines := cmp.Or(req.Lines, defaultLogLines)
		if lines < 1 || lines > helperipc.MaxLogLines {
			return fail(fmt.Errorf("helper: lines must be 1-%d", helperipc.MaxLogLines))
		}
		if at := req.Follow; at == nil || at.Instance == "" {
			if err := s.mayReadLogs(req.Name, req.Owner, req.RecordedOwner); err != nil {
				return fail(err)
			}
		} else {
			lines = req.Lines // 0: this reader goes on
		}
		if req.Follow != nil {
			log, next, err := s.consoleFollow(req.Name, req.Owner, lines, *req.Follow)
			if err != nil {
				return fail(err)
			}
			return helperipc.Response{Log: log, Follow: next}
		}
		log, err := s.consoleTail(req.Name, lines)
		if err != nil {
			return fail(err)
		}
		return helperipc.Response{Log: log}
	}
	return fail(fmt.Errorf("helper: unknown op %q", req.Op))
}

func (s *Server) list() []helperipc.VMInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]helperipc.VMInfo, 0, len(s.vms))
	for _, r := range s.vms {
		out = append(out, r.info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// checkReattach refuses a start that must attach kept storage when that
// storage is missing or not the owner's: an empty vault or a fresh disk is
// never made in its place. The caller holds s.mu, which vault and disk
// removal take too.
func (s *Server) checkReattach(p *policy.Policy, owner int, reattach string) error {
	switch reattach {
	case "":
		return nil
	case helperipc.ReattachVault:
		if p.Resources.VaultMiB == 0 || s.cfg.VaultDir == "" {
			return fmt.Errorf("helper: the policy of %s has no vault, so it cannot attach a kept vault", p.Name)
		}
		dir, err := s.resolveVault(p.Name)
		if err != nil {
			return err
		}
		meta, err := readVaultMeta(dir)
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("helper: there is no kept vault of %s. Nothing was started", p.Name)
		}
		if err != nil {
			return fmt.Errorf("helper: vault %s: %w", p.Name, err)
		}
		return checkVaultPolicy(p, owner, meta, filepath.Join(dir, "vault.raw"))
	case helperipc.ReattachDisk:
		if s.cfg.DiskDir == "" {
			return errors.New("helper: imported disk images need the helper's -disks directory")
		}
		meta, err := readDiskMeta(s.diskDir(p.Name))
		if errors.Is(err, os.ErrNotExist) || (err == nil && meta.Ephemeral) {
			return fmt.Errorf("helper: there is no kept disk of %s. Nothing was started", p.Name)
		}
		if err != nil {
			return fmt.Errorf("helper: disk of %s: %w", p.Name, err)
		}
		if !canUseDisk(meta, owner) {
			return fmt.Errorf("helper: the disk of %s belongs to another user, and only its owner or root may use it", p.Name)
		}
		return nil
	}
	return fmt.Errorf("helper: unknown kind of kept storage %q", reattach)
}

func (s *Server) reserveStart(p *policy.Policy, owner int, requireNewVault bool, reattach string) (*running, error) {
	if owner < 0 {
		return nil, errors.New("helper: invalid VM owner")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	// Check again under the same lock as inventory. A previously admitted
	// request can still be preparing an image after its caller times out.
	if err := helperipc.HostChange(); err != nil {
		return nil, fmt.Errorf("helper: %w", err)
	}
	if err := s.checkVaultOnline(p.Name); err != nil {
		return nil, err
	}
	if requireNewVault && p.Resources.VaultMiB > 0 && s.cfg.VaultDir != "" {
		if _, err := os.Lstat(filepath.Join(s.cfg.VaultDir, p.Name)); err == nil {
			return nil, fmt.Errorf("helper: cannot start %s. A vault of an earlier VM uses this name", p.Name)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("helper: cannot check the vault of %s: %w", p.Name, err)
		}
	}
	if s.vaultBusy[p.Name] {
		return nil, fmt.Errorf("helper: a vault operation is in progress for %s. Try again when it finishes", p.Name)
	}
	if _, dup := s.vms[p.Name]; dup {
		return nil, fmt.Errorf("helper: %s is already running", p.Name)
	}
	// Under the same lock that vault and disk removal take, so the kept
	// storage cannot go between this check and its use.
	if err := s.checkReattach(p, owner, reattach); err != nil {
		return nil, err
	}
	if err := s.checkLimits(p); err != nil {
		return nil, err
	}
	slot := -1
	for i, used := range s.slots {
		if !used {
			slot = i
			break
		}
	}
	if slot < 0 {
		return nil, errors.New("helper: no free VM slots")
	}
	for _, d := range p.GPU.Devices {
		if owner, busy := s.gpus[d]; busy {
			return nil, fmt.Errorf("helper: %s is in use by %s", d, owner)
		}
	}
	for _, d := range p.GPU.Devices {
		s.gpus[d] = p.Name
	}
	s.slots[slot] = true
	r := &running{
		slot: slot, uid: s.cfg.UIDBase + slot, resources: resourcesOf(p),
		info: helperipc.VMInfo{OwnerUID: &owner, Instance: rand.Text(), Name: p.Name, CID: s.cfg.CIDBase + uint32(slot), GPUs: p.GPU.Devices, State: helperipc.StateRunning},
		done: make(chan struct{}),
	}
	s.vms[p.Name] = r
	return r, nil
}

func (s *Server) releaseReservation(r *running, releaseGPUs, releaseUID bool) {
	r.qmpMu.Lock()
	defer r.qmpMu.Unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	if releaseGPUs {
		for _, d := range r.info.GPUs {
			delete(s.gpus, d)
			delete(s.holds, d)
		}
	}
	if releaseUID {
		s.slots[r.slot] = false
	}
	delete(s.vms, r.info.Name)
}

// nameOf returns a VM's name.
func (s *Server) nameOf(r *running) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return r.info.Name
}
