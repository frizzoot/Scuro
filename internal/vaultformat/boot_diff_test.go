package vaultformat

import (
	"reflect"
	"strings"
	"testing"
)

const bootA = `console=ttyS0 panic=-1 loglevel=4 dm-mod.waitfor=/dev/vda,/dev/vdc dm-mod.create="root,,,ro,0 800 verity 1 /dev/vda /dev/vda 4096 4096 100 101 sha256 aaaa 1111;vol-models,,,ro,0 80 verity 1 /dev/vdc /dev/vdc 4096 4096 10 11 sha256 cccc 2222" root=/dev/dm-0 rootfstype=erofs ro init=/usr/bin/scuro-agent scuro.volumes=models:/models scuro.scratch=encrypt scuro.vault=seal scuro.trust=KEY1 scuro.tpm=on scuro.kernel_sha256=kkkk`

func TestBootDiff(t *testing.T) {
	r := func(s, o, n string) string { return strings.ReplaceAll(s, o, n) }
	cases := []struct {
		name string
		now  string
		want []string
	}{
		{"same", bootA, nil},
		{"router key only", r(bootA, "KEY1", "KEY2"), nil},
		{"image", r(bootA, "aaaa", "bbbb"), []string{"image contents"}},
		{"volume", r(bootA, "cccc", "dddd"), []string{"volume models contents"}},
		{"kernel", r(bootA, "kkkk", "llll"), []string{"kernel"}},
		{"switch", r(bootA, "scuro.tpm=on", "scuro.tpm=required"), []string{"TPM setting"}},
		{"scratch", r(bootA, "scuro.scratch=encrypt", "scuro.scratch=plain"), []string{"scratch disk setting"}},
		{"image and kernel", r(r(bootA, "aaaa", "bbbb"), "kkkk", "llll"), []string{"image contents", "kernel"}},
		{"unknown", bootA + " scuro.new=1", []string{"boot option scuro.new"}},
		{"second console", r(bootA, "console=ttyS0", "console=tty0 console=ttyS0"), []string{"boot option console"}},
		{"value of nothing", r(bootA, " ro ", " ro= "), []string{"boot option ro"}},
		{"order", r(bootA, "panic=-1 loglevel=4", "loglevel=4 panic=-1"), []string{"order of boot options"}},
	}
	for _, c := range cases {
		if got := BootDiff(bootA, c.now); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %q, want %q", c.name, got, c.want)
		}
	}
	gone := r(r(r(bootA, ";vol-models,,,ro,0 80 verity 1 /dev/vdc /dev/vdc 4096 4096 10 11 sha256 cccc 2222", ""), " scuro.volumes=models:/models", ""), ",/dev/vdc", "")
	want := []string{"number of disks", "volume models removed", "volume mounts"}
	if got := BootDiff(bootA, gone); !reflect.DeepEqual(got, want) {
		t.Errorf("volume removed: got %q, want %q", got, want)
	}
}
