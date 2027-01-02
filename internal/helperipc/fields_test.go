package helperipc

import (
	"reflect"
	"testing"
)

// helperOps are the ops that the helper answers with one response.
var helperOps = []string{
	OpBuildInfo, OpGPUs, OpList, OpImages, OpRouterIdentity, OpPeerIdentity, OpPreflight, OpStart, OpStartPlan,
	OpRuntimeSave, OpRuntimeLoad, OpSSHLogin, OpStop, OpPowerdown, OpPause, OpResume, OpConsole, OpImageRecover,
	OpImageReconcile, OpImageVerify, OpStorageNameCheck, OpPeerEndorse, OpImageRemove, OpImageSign, OpVaults,
	OpVaultShow, OpDisks, OpVaultRemove, OpDiskRemove, OpRouterSign, OpPeerSign, OpPeerCross, OpLogs,
}

// taken lists the fields that an op of the helper may carry. A field that is
// new in Request belongs here only when the helper reads it.
var taken = map[string]bool{
	"Devices": true, "Policy": true, "Image": true, "Owner": true, "TrustKey": true, "VaultUpgrade": true, "UpgradeID": true,
	"RecoveryKernelSHA": true, "RequireNewVault": true, "Reattach": true, "Runtime": true, "Name": true, "Lines": true,
	"ExpectedInstance": true, "ExpectedManifest": true, "KeepMinRelease": true, "ExpectedVaultID": true, "ExpectedDiskID": true,
	"Manifest": true, "Signature": true, "PreserveManifest": true, "SignMsg": true, "Endorsement": true,
	"Peer": true, "Follow": true, "RecordedOwner": true,
}

func TestHelperTakesOnlyTheFieldsOfAnOp(t *testing.T) {
	typ := reflect.TypeFor[Request]()
	seen := map[string]bool{}
	for _, op := range helperOps {
		if err := CheckHelperFields(Request{Op: op}); err != nil {
			t.Errorf("%s alone: %v", op, err)
		}
		for i := range typ.NumField() {
			f := typ.Field(i)
			if f.Name == "Op" {
				continue
			}
			req := Request{Op: op}
			v := reflect.ValueOf(&req).Elem().Field(i)
			switch v.Kind() {
			case reflect.String:
				v.SetString("x")
			case reflect.Int:
				v.SetInt(1)
			case reflect.Uint64:
				v.SetUint(1)
			case reflect.Bool:
				v.SetBool(true)
			case reflect.Slice:
				v.Set(reflect.MakeSlice(v.Type(), 1, 1))
			case reflect.Pointer:
				v.Set(reflect.New(v.Type().Elem()))
			default:
				t.Fatalf("%s: unknown kind %s", f.Name, v.Kind())
			}
			if CheckHelperFields(req) == nil {
				seen[f.Name] = true
				if !taken[f.Name] {
					t.Errorf("%s: the helper takes %s", op, f.Name)
				}
			}
		}
	}
	for f := range taken {
		if !seen[f] {
			t.Errorf("no op takes %s", f)
		}
	}
	for _, req := range []Request{{Op: OpVaults, Owner: -1}, {Op: OpDisks, Owner: -1}, {Op: OpStart, Owner: -1}, {Op: OpStop, Name: "x", Port: 1},
		{Op: OpLogs, Follow: &LogPosition{Offset: 1}}, {Op: OpLogs, Follow: &LogPosition{Instance: "x", Offset: 1}, Lines: 1},
		{Op: OpLogs, Follow: &LogPosition{Instance: "x", Offset: -1}}, {Op: OpLogs, Owner: -1}, {Op: OpClone, Name: "x"}, {}} {
		if CheckHelperFields(req) == nil {
			t.Errorf("accepted %+v", req)
		}
	}
}
