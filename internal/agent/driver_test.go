package agent

import (
	"reflect"
	"strings"
	"testing"
)

const testKernel = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

func driverJSON(extra string) []byte {
	return []byte(`{"version":1,"vendor":"nvidia","driver":"595.112.07","kernel_sha256":"` + testKernel + `",` +
		`"modules":["modules/nvidia.ko","modules/nvidia-uvm.ko"]` + extra + `}`)
}

func TestParseDriver(t *testing.T) {
	d, err := ParseDriver(driverJSON(""), testKernel)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"/driver/modules/nvidia.ko", "/driver/modules/nvidia-uvm.ko"}
	if got := d.ModulePaths(); !reflect.DeepEqual(got, want) {
		t.Fatalf("module paths %v", got)
	}
	if _, err := ParseDriver(driverJSON(""), ""); err != nil {
		t.Fatalf("no kernel hash on the command line must not refuse: %v", err)
	}
}

func TestParseDriverRefuses(t *testing.T) {
	for name, c := range map[string]struct {
		data   string
		kernel string
		want   string
	}{
		"other kernel":  {string(driverJSON("")), strings.Repeat("b", 64), "another kernel"},
		"unknown field": {string(driverJSON(`,"x":1`)), "", "unknown field"},
		"escape":        {strings.Replace(string(driverJSON("")), "modules/nvidia.ko", "modules/../../etc/x.ko", 1), "", "bad module path"},
		"absolute":      {strings.Replace(string(driverJSON("")), "modules/nvidia.ko", "/etc/x.ko", 1), "", "bad module path"},
		"vendor":        {strings.Replace(string(driverJSON("")), `"nvidia"`, `"other"`, 1), "", "vendor"},
		"version":       {strings.Replace(string(driverJSON("")), "595.112.07", "595;rm", 1), "", "driver version"},
	} {
		if _, err := ParseDriver([]byte(c.data), c.kernel); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want %q", name, err, c.want)
		}
	}
}

func TestParseVolumesDriver(t *testing.T) {
	v, err := ParseVolumes("ro scuro.volumes=nvidia-595:/driver,llm:/models")
	if err != nil || len(v) != 2 || v[0].Mount != "/driver" {
		t.Fatalf("%v %v", v, err)
	}
	if _, err := ParseVolumes("scuro.volumes=x:/etc"); err == nil {
		t.Fatal("a volume landed outside the fixed mountpoints")
	}
	if got := kernelSHAFromCmdline("a scuro.kernel_sha256=" + testKernel + " b"); got != testKernel {
		t.Fatalf("kernel hash %q", got)
	}
}
