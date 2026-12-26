package agent

import (
	"errors"
	"os"
	"testing"
)

func TestConfiguredVaultMustBePresent(t *testing.T) {
	for _, cmd := range []string{"scuro.vault=seal", "console=ttyS0 scuro.vault=plain", "scuro.vault=unknown"} {
		if err := missingVault(cmd, os.ErrNotExist); err == nil {
			t.Errorf("configured vault allowed to disappear: %s", cmd)
		}
	}
	if err := missingVault("console=ttyS0", os.ErrNotExist); err != nil {
		t.Fatal(err)
	}
	if err := missingVault("console=ttyS0", errors.New("device discovery failed")); err == nil {
		t.Fatal("discovery failure was ignored")
	}
}
