package helper

import (
	"strings"
	"testing"

	"scuro/internal/gpu"
	"scuro/internal/imagesig"
)

func driverVolume(version, kernel, devices string) string {
	d := `"driver":{"vendor":"nvidia","version":"` + version + `","kernel_sha256":"` + kernel + `"` + devices + `}`
	return strings.TrimSuffix(goodVolume, "}") + "," + d + "}"
}

func TestPickDriver(t *testing.T) {
	keys := []imagesig.PublicKey{testKey.pub}
	dir := t.TempDir()
	writeVolume(t, dir, "model", goodVolume)
	writeVolume(t, dir, "nvidia-old", driverVolume("550.163.01", "k1", ""))
	writeVolume(t, dir, "nvidia-new", driverVolume("595.112.07", "k1", ""))
	writeVolume(t, dir, "nvidia-other-kernel", driverVolume("600.1", "k2", ""))
	ampere := []card{{Addr: "0000:01:00.0", Vendor: gpu.VendorNVIDIA, Device: "0x2484"}}

	pick := func(want, kernel string, cards []card) (string, error) {
		v, err := pickDriver(dir, want, kernel, cards, false, keys)
		if err != nil {
			return "", err
		}
		return v.Name, nil
	}
	if got, err := pick("auto", "k1", ampere); err != nil || got != "nvidia-new" {
		t.Fatalf("auto picked %q, %v; want the newest for the kernel", got, err)
	}
	writeVolume(t, dir, "nvidia-ga10x", driverVolume("595.112.07", "k1", `,"devices":["0x2000-0x217f","0x2200-0x2fff"]`))
	writeVolume(t, dir, "nvidia-tu10x", driverVolume("595.112.07", "k1", `,"devices":["0x1e00-0x1fff","0x2180-0x21ff"]`))
	if got, _ := pick("auto", "k1", ampere); got != "nvidia-ga10x" {
		t.Fatalf("auto picked %q; want the one made for this card", got)
	}
	turing := []card{{Addr: "0000:01:00.0", Vendor: gpu.VendorNVIDIA, Device: "0x1e87"}}
	if got, _ := pick("auto", "k1", turing); got != "nvidia-tu10x" {
		t.Fatalf("auto picked %q for a Turing card", got)
	}
	unknown := []card{{Addr: "0000:01:00.0", Vendor: gpu.VendorNVIDIA, Device: "0x3100"}}
	if got, _ := pick("auto", "k1", unknown); got != "nvidia-new" {
		t.Fatalf("auto picked %q for a card no split volume covers", got)
	}
	mixed := append(append([]card{}, ampere...), card{Addr: "0000:02:00.0", Vendor: gpu.VendorNVIDIA, Device: "0x1e87"})
	if got, _ := pick("auto", "k1", mixed); got != "nvidia-new" {
		t.Fatalf("auto picked %q for an Ampere and a Turing card together", got)
	}
	// The same driver with newer files of Scuro has a volume of its own.
	writeVolume(t, dir, "nvidia-r1-ga10x", driverVolume("595.112.07", "k1", `,"revision":1,"devices":["0x2000-0x217f","0x2200-0x2fff"]`))
	if got, _ := pick("auto", "k1", ampere); got != "nvidia-r1-ga10x" {
		t.Fatalf("auto picked %q; want the newer revision", got)
	}
	if got, err := pick("nvidia-ga10x", "k1", ampere); err != nil || got != "nvidia-ga10x" {
		t.Fatalf("a vault cannot keep its older volume: %q %v", got, err)
	}
	if _, err := pick("auto", "k3", ampere); err == nil || !strings.Contains(err.Error(), "another kernel") {
		t.Fatalf("no volume for the kernel: %v", err)
	}
	if _, err := pick("auto", "k1", []card{{Addr: "0000:02:00.0", Vendor: gpu.VendorAMD, Device: "0x73bf"}}); err == nil {
		t.Fatal("picked an NVIDIA driver for an AMD card")
	}
	if got, err := pick("nvidia-old", "k1", ampere); err != nil || got != "nvidia-old" {
		t.Fatalf("named driver: %q %v", got, err)
	}
	if _, err := pick("nvidia-old", "k2", ampere); err == nil {
		t.Fatal("named driver accepted under another kernel")
	}
	if _, err := pick("nvidia-tu10x", "k1", ampere); err == nil {
		t.Fatal("named driver for the wrong device accepted")
	}
	if _, err := pick("model", "k1", ampere); err == nil {
		t.Fatal("a data volume was accepted as a driver")
	}
}

func TestCompareVersions(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{{"595.112.07", "595.99.02", 1}, {"550.163.01", "595.1", -1}, {"1.2", "1.2.0", 0}} {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Errorf("%s vs %s: %d", c.a, c.b, got)
		}
	}
}

func TestDeviceInRange(t *testing.T) {
	for _, c := range []struct {
		dev, r string
		want   bool
	}{{"0x2484", "0x2200-0x2fff", true}, {"0x2484", "0x2484", true}, {"0x1e87", "0x2200-0x2fff", false}, {"zz", "0x0-0xffff", false}, {"0x2484", "x-y", false}} {
		if got := deviceInRange(c.dev, c.r); got != c.want {
			t.Errorf("%s in %s: %v", c.dev, c.r, got)
		}
	}
}
