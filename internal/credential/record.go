// Package credential defines bounded, versioned credential payloads. It owns
// structure and use validation, not persistence, ownership or network grants.
package credential

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"unicode/utf8"

	"scuro/internal/strictjson"
)

type Kind string

const (
	Opaque           Kind = "opaque"
	APIKey           Kind = "api_key"
	UsernamePassword Kind = "username_password"
	Schema                = 1
	MaxScalarBytes        = 4096
	// JSON escaping can expand each input byte sixfold.
	MaxEncodedBytes = 32 << 10
)

func (k Kind) Supported() bool { return k.HeaderCompatible() || k == UsernamePassword }

func (k Kind) Label() string {
	switch k {
	case Opaque:
		return "General"
	case APIKey:
		return "API key"
	case UsernamePassword:
		return "Login"
	}
	return string(k)
}

// UserKind accepts the friendly CLI name without changing existing wire IDs.
func UserKind(s string) Kind {
	if s == "general" {
		return Opaque
	}
	if s == "login" {
		return UsernamePassword
	}
	return Kind(s)
}

// UnmarshalJSON accepts the names people use (general, api_key, login) as well
// as the stored identifiers, so a policy, an imported secret file and the CLI
// all spell types the same way. Writing always uses the stored identifier.
func (k *Kind) UnmarshalJSON(data []byte) error {
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return err
	}
	*k = UserKind(s)
	return nil
}

// HeaderCompatible is a consumer allowlist, independent of future storage kinds.
func (k Kind) HeaderCompatible() bool { return k == Opaque || k == APIKey }

// Fields is validated as one closed shape per supported secret type.
type Fields struct {
	Value    string `json:"value,omitempty"`
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

type Record struct {
	Schema int    `json:"schema"`
	Type   Kind   `json:"type"`
	Fields Fields `json:"fields"`
}

// Parse also sanitizes syntax errors that json.Unmarshal can return before it
// invokes a custom unmarshaler. Use it at file/stdin entry points.
func Parse(data []byte) (Record, error) {
	var r Record
	err := r.UnmarshalJSON(data)
	return r, err
}

// Stored is Parse for a record that Scuro itself wrote. What this build does not
// know in it is a strictjson.NewerError. It names no field: that could be a part
// of a secret.
func Stored(data []byte) (Record, error) {
	if err := strictjson.Version(strictjson.VersionIn(data, "schema"), Schema); err != nil {
		return Record{}, err
	}
	var head struct {
		Type Kind `json:"type"`
	}
	if json.Unmarshal(data, &head) == nil && head.Type != "" && !head.Type.Supported() {
		return Record{}, &strictjson.NewerError{What: "an unknown secret type"}
	}
	type plain Record
	if strictjson.IsNewer(strictjson.Stored(data, new(plain))) {
		return Record{}, &strictjson.NewerError{What: "an unknown field in its value"}
	}
	return Parse(data)
}

func NewScalar(kind Kind, value string) (Record, error) {
	if !kind.HeaderCompatible() {
		return Record{}, errors.New("unsupported secret type for a single value")
	}
	r := Record{Schema: Schema, Type: kind, Fields: Fields{Value: value}}
	return r, r.Validate()
}

func NewUsernamePassword(username, password string) (Record, error) {
	r := Record{Schema: Schema, Type: UsernamePassword, Fields: Fields{Username: username, Password: password}}
	return r, r.Validate()
}

func (r Record) Bytes() int {
	return len(r.Fields.Value) + len(r.Fields.Username) + len(r.Fields.Password)
}

func (k Kind) FieldNames() []string {
	if k == UsernamePassword {
		return []string{"username", "password"}
	}
	return []string{"value"}
}

// Validate deliberately never includes supplied field names or values in errors.
func (r Record) Validate() error {
	if r.Schema != Schema {
		return errors.New("unsupported secret schema")
	}
	if !r.Type.Supported() {
		return errors.New("unknown secret type. Choose General, API key, or Login")
	}
	if r.Type == UsernamePassword {
		if r.Fields.Value != "" {
			return errors.New("a Login needs separate username and password fields")
		}
		if strings.Contains(r.Fields.Username, ":") {
			return errors.New("username cannot contain a colon. Use separate username and password fields")
		}
		if r.Bytes() > MaxScalarBytes {
			return errors.New("username and password together must fit in 4096 bytes")
		}
		if err := checkLine(r.Fields.Username); err != nil {
			return errors.New("username must contain 1-4096 bytes of UTF-8 text on one line")
		}
		if err := checkLine(r.Fields.Password); err != nil {
			return errors.New("password must contain 1-4096 bytes of UTF-8 text on one line")
		}
		return nil
	}
	if r.Fields.Username != "" || r.Fields.Password != "" {
		return errors.New("this secret type accepts one value")
	}
	v := r.Fields.Value
	return checkLine(v)
}

func checkLine(v string) error {
	if len(v) == 0 || len(v) > MaxScalarBytes {
		return errors.New("the secret value must contain 1-4096 bytes")
	}
	if !utf8.ValidString(v) {
		return errors.New("the secret value must be valid UTF-8")
	}
	for i := range v {
		if v[i] < 0x20 || v[i] == 0x7f {
			return errors.New("the secret value must fit in one HTTP header line")
		}
	}
	return nil
}

// BasicAuth is short-lived request material, never management metadata.
type BasicAuth struct{ Token, Username, Password string }

func (r Record) BasicValue() (BasicAuth, error) {
	if r.Type != UsernamePassword {
		return BasicAuth{}, errors.New("this HTTP Basic rule needs a Login secret")
	}
	if err := r.Validate(); err != nil {
		return BasicAuth{}, err
	}
	return BasicAuth{Token: base64.StdEncoding.EncodeToString([]byte(r.Fields.Username + ":" + r.Fields.Password)), Username: r.Fields.Username, Password: r.Fields.Password}, nil
}

// HeaderValue returns a single-value secret unchanged. Login uses BasicValue;
// it is never implicitly flattened into a scalar or workload environment value.
func (r Record) HeaderValue(expected Kind) (string, error) {
	if !r.Type.HeaderCompatible() {
		return "", errors.New("Login secrets need an explicit HTTP Basic rule")
	}
	if err := r.Validate(); err != nil {
		return "", err
	}
	if expected != "" && expected != r.Type {
		return "", errors.New("the secret type does not match the policy requirement")
	}
	return r.Fields.Value, nil
}

// UnmarshalJSON rejects duplicate/unknown/noncanonical keys and trailing input.
// Decoder errors are sanitized because even a malformed key can contain a secret.
func (r *Record) UnmarshalJSON(data []byte) error {
	bad := errors.New("invalid secret structure. Use schema, type and the fields required by that type")
	if len(data) > MaxEncodedBytes || !utf8.Valid(data) {
		return bad
	}
	if err := checkObject(data, map[string]bool{"schema": true, "type": true, "fields": true}); err != nil {
		return bad
	}
	type plain Record
	var p plain
	if err := strictjson.Unmarshal(data, &p); err != nil {
		return bad
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(data, &fields); err != nil {
		return bad
	}
	allowed := map[string]bool{}
	for _, name := range p.Type.FieldNames() {
		allowed[name] = true
	}
	if err := checkObject(fields["fields"], allowed); err != nil {
		return bad
	}
	result := Record(p)
	if err := result.Validate(); err != nil {
		return err
	}
	*r = result
	return nil
}

func checkObject(data []byte, allowed map[string]bool) error {
	d := json.NewDecoder(bytes.NewReader(data))
	start, err := d.Token()
	if err != nil || start != json.Delim('{') {
		return errors.New("object required")
	}
	seen := map[string]bool{}
	for d.More() {
		t, err := d.Token()
		if err != nil {
			return err
		}
		key, ok := t.(string)
		if !ok || !allowed[key] || seen[key] {
			return errors.New("invalid field")
		}
		seen[key] = true
		var raw json.RawMessage
		if err := d.Decode(&raw); err != nil {
			return err
		}
	}
	if _, err := d.Token(); err != nil {
		return err
	}
	if len(seen) != len(allowed) {
		return errors.New("missing field")
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing input")
	}
	return nil
}
