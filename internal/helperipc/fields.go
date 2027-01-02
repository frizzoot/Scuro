package helperipc

import (
	"fmt"
	"reflect"
)

// CheckHelperFields is the helper's first check of a request: it refuses one
// that sets any field its op does not take. Each op names the fields that it
// reads, so that a field added to Request later is refused everywhere until an
// op asks for it. The vault streams have their own check (ValidateVaultRequest).
func CheckHelperFields(req Request) error {
	want := Request{Op: req.Op}
	switch req.Op {
	case OpBuildInfo, OpGPUs, OpLimits, OpList, OpImages, OpRouterIdentity, OpPeerIdentity:
	case OpPreflight:
		want.Devices = req.Devices
	case OpStart:
		want.TrustKey, want.VaultUpgrade, want.UpgradeID, want.RecoveryKernelSHA = req.TrustKey, req.VaultUpgrade, req.UpgradeID, req.RecoveryKernelSHA
		want.ExpectedManifest, want.KeepMinRelease = req.ExpectedManifest, req.KeepMinRelease
		fallthrough
	case OpStartPlan:
		want.Policy, want.Image, want.Owner = req.Policy, req.Image, req.Owner
		want.RequireNewVault, want.Reattach = req.RequireNewVault, req.Reattach
	case OpRuntimeSave:
		want.Runtime, want.TrustKey = req.Runtime, req.TrustKey
		fallthrough
	case OpRuntimeLoad, OpSSHLogin, OpStop, OpPowerdown, OpPause, OpResume, OpConsole:
		want.Name, want.ExpectedInstance = req.Name, req.ExpectedInstance
	case OpImageRecover, OpImageReconcile:
		want.Image = req.Image
	case OpImageVerify, OpStorageNameCheck:
		want.Name = req.Name
	case OpPeerEndorse:
		want.Name, want.Peer = req.Name, req.Peer
	case OpImageRemove:
		want.Name, want.ExpectedManifest = req.Name, req.ExpectedManifest
	case OpImageSign:
		want.Name, want.Manifest, want.Signature, want.PreserveManifest = req.Name, req.Manifest, req.Signature, req.PreserveManifest
	case OpVaults:
		want.Owner = req.Owner
	case OpVaultShow, OpDisks:
		want.Name, want.Owner = req.Name, req.Owner
	case OpVaultRemove:
		want.Name, want.Owner, want.ExpectedVaultID = req.Name, req.Owner, req.ExpectedVaultID
	case OpDiskRemove:
		want.Name, want.Owner, want.ExpectedDiskID = req.Name, req.Owner, req.ExpectedDiskID
	case OpRouterSign, OpPeerSign:
		want.SignMsg = req.SignMsg
	case OpPeerCross:
		want.Name, want.Endorsement = req.Name, req.Endorsement
	case OpLogs:
		want.Name, want.Owner, want.Follow, want.RecordedOwner = req.Name, req.Owner, req.Follow, req.RecordedOwner
		if req.Owner < 0 {
			return fmt.Errorf("helper: invalid VM owner")
		}
		if at := req.Follow; at == nil || at.Instance == "" || at.Offset == 0 {
			want.Lines = req.Lines
			if at != nil && at.Offset != 0 {
				return fmt.Errorf("helper: a log position needs its boot")
			}
		} else {
			if at.Offset < 0 {
				return fmt.Errorf("helper: invalid log position")
			}
		}
	default:
		return fmt.Errorf("helper: unknown op %q", req.Op)
	}
	if !reflect.DeepEqual(req, want) {
		return fmt.Errorf("helper: unexpected fields for op %q", req.Op)
	}
	if req.Owner < 0 {
		return fmt.Errorf("helper: invalid owner for op %q", req.Op)
	}
	return nil
}
