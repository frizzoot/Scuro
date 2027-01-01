package daemon

import (
	"bytes"
	"encoding/json"
	"strings"
	"sync"
	"testing"

	"scuro/internal/credential"
	"scuro/internal/helperipc"
)

func TestTypedCreateGuardRequiresACompatibleDecoder(t *testing.T) {
	p := typedPayload(t, credential.APIKey, "DUMMY-CREATE")
	for _, create := range []bool{false, true} {
		req := helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "key", Credential: &p, SecretCreateOnly: create}
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		// The older typed-set request shape did not accept a create guard.
		var old struct {
			Op         string             `json:"op"`
			Name       string             `json:"name"`
			Credential *credential.Record `json:"credential"`
		}
		d := json.NewDecoder(bytes.NewReader(data))
		d.DisallowUnknownFields()
		if err := d.Decode(&old); (err != nil) != create {
			t.Fatal("new guard was ignored or default request changed")
		}
	}
}

func TestTypedCreateOnlyIsAtomicAndPreservesExistingRecords(t *testing.T) {
	d := secretDaemon(t, "")
	p := typedPayload(t, credential.APIKey, "DUMMY-CREATE")
	req := helperipc.Request{Op: helperipc.OpSecretSetTyped, Name: "key", Credential: &p, SecretCreateOnly: true}
	var wg sync.WaitGroup
	results := make(chan helperipc.Response, 2)
	for range 2 {
		wg.Add(1)
		go func() { defer wg.Done(); results <- d.DoAs(1005, req) }()
	}
	wg.Wait()
	close(results)
	succeeded := 0
	for r := range results {
		if r.Error == "" {
			succeeded++
		}
	}
	if succeeded != 1 {
		t.Fatal("create-only allowed more or less than one creator")
	}
	if err := d.setSecret(1005, "legacy", "DUMMY-LEGACY"); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"key", "legacy"} {
		req.Name = name
		if r := d.DoAs(1005, req); !strings.Contains(r.Error, "already exists") {
			t.Fatal("existing record was not refused")
		}
	}
	req.Name, req.SecretRevision = "key", 1
	if r := d.DoAs(1005, req); r.Error == "" {
		t.Fatal("ambiguous revision/create guards accepted")
	}
	req.SecretRevision = 0
	if r := d.DoAs(1000, req); !strings.Contains(r.Error, "belongs to another user") {
		t.Fatal("cross-owner create succeeded")
	}
	if got, _ := d.Secrets.Get("legacy", 1005); got != "DUMMY-LEGACY" {
		t.Fatal("create-only changed legacy bytes")
	}
	rows, _, _ := d.listTypedSecrets(1005)
	if len(rows) != 2 || rows[0].Revision != 1 {
		t.Fatal("refusal changed the existing revision")
	}
}
