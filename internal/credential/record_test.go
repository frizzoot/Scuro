package credential

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestRecordClosedSchemaAndSafeErrors(t *testing.T) {
	valid := `{"schema":1,"type":"api_key","fields":{"value":"DUMMY-CREDENTIAL"}}`
	for _, data := range []string{
		strings.Replace(valid, `"schema":1`, `"schema":2`, 1),
		strings.Replace(valid, `"type":"api_key"`, `"type":"ssh_key"`, 1),
		strings.Replace(valid, `"fields":`, `"Fields":`, 1),
		strings.Replace(valid, `"value":"DUMMY-CREDENTIAL"`, `"value":"DUMMY-CREDENTIAL","value":"other"`, 1),
		strings.Replace(valid, `"schema":1`, `"schema":1,"schema":1`, 1),
		strings.Replace(valid, `"value":`, `"DUMMY-CREDENTIAL":`, 1),
		strings.Replace(valid, `"value":"DUMMY-CREDENTIAL"`, `"value":null`, 1),
		strings.Replace(valid, `"fields":{"value":"DUMMY-CREDENTIAL"}`, `"fields":null`, 1),
		strings.Replace(valid, `"schema":1,`, ``, 1),
		valid + `{}`, `null`, `[]`, strings.Repeat(" ", MaxEncodedBytes+1),
	} {
		var r Record
		err := json.Unmarshal([]byte(data), &r)
		if err == nil {
			t.Fatalf("accepted malformed credential: %s", data)
		}
		if strings.Contains(err.Error(), "DUMMY-CREDENTIAL") {
			t.Fatal("decoder error disclosed credential input")
		}
	}
	var r Record
	if err := json.Unmarshal([]byte(valid), &r); err != nil {
		t.Fatal(err)
	}
	if value, err := r.HeaderValue(APIKey); err != nil || value != "DUMMY-CREDENTIAL" {
		t.Fatal("header resolution failed")
	}
	if _, err := r.HeaderValue(Opaque); err == nil {
		t.Fatal("wrong expected type accepted")
	}
}

func TestScalarLimitsAndRoundTrip(t *testing.T) {
	for _, value := range []string{"", "line\nline", "bad\r", "bad\x00", "bad\x7f", string([]byte{0xff}), strings.Repeat("a", MaxScalarBytes+1)} {
		if _, err := NewScalar(APIKey, value); err == nil {
			t.Fatal("invalid scalar accepted")
		}
	}
	for _, value := range []string{"spaces and = signs", strings.Repeat("<", MaxScalarBytes), "unicode-\u2028-\u00e9"} {
		r, err := NewScalar(APIKey, value)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Record
		if err := json.Unmarshal(encoded, &back); err != nil || !reflect.DeepEqual(r, back) {
			t.Fatal("record failed lossless round trip", err)
		}
	}
}

func FuzzRecord(f *testing.F) {
	f.Add([]byte(`{"schema":1,"type":"username_password","fields":{"username":"dummy-user","password":"dummy-password"}}`))
	f.Add([]byte(`{"schema":1,"type":"api_key","fields":{"value":"dummy"}}`))
	f.Add([]byte(`{"schema":1,"type":"opaque","fields":{"value":"x","value":"y"}}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		var r Record
		if json.Unmarshal(data, &r) != nil {
			return
		}
		if err := r.Validate(); err != nil {
			t.Fatal("accepted record fails validation")
		}
		encoded, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		var back Record
		if err := json.Unmarshal(encoded, &back); err != nil || !reflect.DeepEqual(r, back) {
			t.Fatal("accepted record cannot round trip")
		}
		if r.Type == UsernamePassword {
			if _, err := back.BasicValue(); err != nil {
				t.Fatal("pair cannot be used for HTTP Basic")
			}
			if _, err := back.HeaderValue(""); err == nil {
				t.Fatal("pair used as a scalar")
			}
		} else if value, err := back.HeaderValue(r.Type); err != nil || value != r.Fields.Value {
			t.Fatal("record changed during resolution")
		}
	})
}
