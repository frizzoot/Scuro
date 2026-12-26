package cli

import (
	"reflect"
	"testing"

	"scuro/internal/helperipc"
	"scuro/internal/vaultbackup"
)

func TestVaultsOnImage(t *testing.T) {
	on := func(img string) *vaultbackup.Boot { return &vaultbackup.Boot{Image: img} }
	vaults := []helperipc.VaultInfo{
		{Name: "web", Mode: helperipc.VaultSealed, Boot: on("base")},
		{Name: "api", Mode: helperipc.VaultSealed, Boot: on("base")},
		{Name: "other", Mode: helperipc.VaultSealed, Boot: on("gpu")},
		{Name: "empty", Mode: helperipc.VaultSealed, Empty: true, Boot: on("base")},
		{Name: "plain", Mode: helperipc.VaultPlain, Boot: on("base")},
		{Name: "legacy", Mode: helperipc.VaultSealed},
	}
	if got, want := vaultsOnImage(vaults, "base"), []string{"api", "web"}; !reflect.DeepEqual(got, want) {
		t.Fatalf("got %q, want %q", got, want)
	}
	if got := vaultsOnImage(vaults, "none"); got != nil {
		t.Fatalf("got %q, want none", got)
	}
}
