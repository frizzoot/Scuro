package app

import (
	"strings"
	"testing"

	"scuro/internal/helperipc"
)

func TestGPUBusy(t *testing.T) {
	if msg := GPUBusy(&helperipc.Response{VMs: []helperipc.VMInfo{{Name: "cpu"}}}, ""); msg != "" {
		t.Errorf("CPU VM blocks give: %q", msg)
	}
	msg := GPUBusy(&helperipc.Response{VMs: []helperipc.VMInfo{{Name: "cpu"}, {Name: "llm", GPUs: []string{"0000:01:00.0"}}}}, "")
	if !strings.Contains(msg, "scuro stop llm") {
		t.Errorf("got %q", msg)
	}
}
