package credential

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func TestUsernamePasswordClosedShapeAndBasicRendering(t *testing.T) {
	r, err := NewUsernamePassword("sample-user", "sample:password")
	if err != nil {
		t.Fatal(err)
	}
	auth, err := r.BasicValue()
	if err != nil || auth.Token != base64.StdEncoding.EncodeToString([]byte("sample-user:sample:password")) {
		t.Fatal("incorrect Basic representation")
	}
	if _, err := r.HeaderValue(UsernamePassword); err == nil {
		t.Fatal("pair was implicitly used as a single value")
	}
	encoded, _ := json.Marshal(r)
	if strings.Contains(string(encoded), `"value"`) {
		t.Fatal("pair included scalar field")
	}
	if parsed, err := Parse(encoded); err != nil || parsed != r {
		t.Fatal("pair did not round-trip")
	}
	for _, fields := range []string{
		`{"username":"DUMMY-u","password":"DUMMY-p","value":"DUMMY-v"}`,
		`{"username":"DUMMY-u"}`, `{"password":"DUMMY-p"}`,
		`{"username":"DUMMY-u","password":"DUMMY-p","password":"other"}`,
		`{"Username":"DUMMY-u","password":"DUMMY-p"}`,
		`{"username":"DUMMY-u","password":null}`,
		`{"username":"DUMMY:u","password":"DUMMY-p"}`,
	} {
		_, err := Parse([]byte(`{"schema":1,"type":"username_password","fields":` + fields + `}`))
		if err == nil || strings.Contains(err.Error(), "DUMMY") {
			t.Fatal("invalid pair accepted or disclosed")
		}
	}
	for _, pair := range [][2]string{{"", "p"}, {"u", ""}, {"u\n", "p"}, {"u", "p\r"}, {"u", string([]byte{255})}, {strings.Repeat("u", MaxScalarBytes), "p"}} {
		if _, err := NewUsernamePassword(pair[0], pair[1]); err == nil {
			t.Fatal("invalid pair accepted")
		}
	}
	if r, err := NewUsernamePassword(strings.Repeat("<", 4095), "p"); err != nil || r.Bytes() != 4096 {
		t.Fatal("combined byte bound incorrect")
	}
	if Opaque.Label() != "General" || UserKind("general") != Opaque || UserKind("opaque") != Opaque {
		t.Fatal("General changed the stored identifier")
	}
}

func TestUserNamesAreAcceptedWhereverATypeIsRead(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want Kind
	}{{"general", Opaque}, {"opaque", Opaque}, {"api_key", APIKey}, {"login", UsernamePassword}, {"username_password", UsernamePassword}} {
		var k Kind
		if err := json.Unmarshal([]byte(`"`+tc.in+`"`), &k); err != nil || k != tc.want {
			t.Fatalf("%q -> %q, %v; want %q", tc.in, k, err, tc.want)
		}
	}
	// Names are not case-folded, and unknown names stay unsupported.
	var k Kind
	_ = json.Unmarshal([]byte(`"Login"`), &k)
	if k.Supported() {
		t.Fatal("a differently cased name was accepted")
	}
	// A secret file may use the user's name; it is stored under the identifier.
	r, err := Parse([]byte(`{"schema":1,"type":"login","fields":{"username":"u","password":"p"}}`))
	if err != nil || r.Type != UsernamePassword {
		t.Fatalf("login file: %v %q", err, r.Type)
	}
	out, _ := json.Marshal(r)
	if !strings.Contains(string(out), `"username_password"`) {
		t.Fatalf("stored form changed: %s", out)
	}
}
