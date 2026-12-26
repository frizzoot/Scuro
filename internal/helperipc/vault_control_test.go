package helperipc

import "testing"

func TestVaultRequestsRejectWorkloadControlFields(t *testing.T) {
	valid := Request{Op: OpVaultShow, Name: "project", Owner: 1000}
	if err := ValidateVaultRequest(valid); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{"control", "instance"} {
		req := valid
		if field == "control" {
			req.ControlAction = ControlVMsResume
		} else {
			req.ExpectedInstance = "another-instance"
		}
		if err := ValidateVaultRequest(req); err == nil {
			t.Fatalf("vault inspection accepted %s fields", field)
		}
	}
}
