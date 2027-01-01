package daemon

import (
	"bytes"
	"cmp"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode/utf8"

	"scuro/internal/credential"
	"scuro/internal/strictjson"
)

const typedSecretVersion = 2
const maxStoredSecretBytes = 64 << 10

// validateSecretJSON rejects ambiguous keys before decoding the envelope, and
// bounds the depth.
func validateSecretJSON(data []byte) error {
	d := json.NewDecoder(bytes.NewReader(data))
	var value func(int) error
	value = func(depth int) error {
		if depth > 4 {
			return errors.New("secret envelope too deep")
		}
		t, err := d.Token()
		if err != nil {
			return err
		}
		delim, ok := t.(json.Delim)
		if !ok {
			return nil
		}
		if delim != '{' {
			return errors.New("object required")
		}
		seen := map[string]bool{}
		for d.More() {
			t, err := d.Token()
			if err != nil {
				return err
			}
			key, ok := t.(string)
			if !ok || seen[key] {
				return errors.New("duplicate secret field")
			}
			for _, c := range key {
				if !(c >= 'a' && c <= 'z' || c == '_') {
					return errors.New("invalid secret field")
				}
			}
			seen[key] = true
			if err := value(depth + 1); err != nil {
				return err
			}
		}
		_, err = d.Token()
		return err
	}
	if err := value(0); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing secret data")
	}
	return nil
}

// newerSecret returns a NewerError for the file of a secret that has something
// this build does not know. Such a file is good, also when it breaks the rules
// that validateSecretJSON has for the files of this build.
func newerSecret(data []byte) error {
	version := strictjson.VersionIn(data, "version")
	if err := cmp.Or(strictjson.Version(version, typedSecretVersion), strictjson.Version(strictjson.VersionIn(data, "schema"), credential.Schema)); err != nil {
		return err
	}
	if version != typedSecretVersion {
		return nil
	}
	// The value is read apart, because the errors of its decoder hide the reason.
	var v struct {
		storedSecret
		Payload json.RawMessage `json:"payload"`
	}
	if err := strictjson.Stored(data, &v); strictjson.IsNewer(err) {
		return err
	}
	if v.Type != "" && !v.Type.Supported() {
		return &strictjson.NewerError{What: fmt.Sprintf("the secret type %q", v.Type)}
	}
	if v.Payload != nil {
		if _, err := credential.Stored(v.Payload); strictjson.IsNewer(err) {
			return err
		}
	}
	return nil
}

func decodeStoredSecret(data []byte, name string) (storedSecret, error) {
	bad := errors.New("invalid secret envelope")
	if len(data) > maxStoredSecretBytes || !utf8.Valid(data) {
		return storedSecret{}, bad
	}
	if err := newerSecret(data); err != nil {
		return storedSecret{}, err
	}
	if err := validateSecretJSON(data); err != nil {
		return storedSecret{}, bad
	}
	var v storedSecret
	if err := strictjson.Unmarshal(data, &v); err != nil {
		return storedSecret{}, bad
	}
	if v.Name != name {
		return v, bad
	}
	// Every secret is typed. A file from the first, untyped format (no
	// version) is refused; set that secret again.
	if v.Version != typedSecretVersion {
		return v, bad
	}
	if !v.Type.Supported() || v.Schema != credential.Schema || v.Revision == 0 || v.Bytes < 1 || v.Bytes > MaxSecretBytes || (v.Payload == nil) == (v.Sealed == "") {
		return v, bad
	}
	if v.Payload != nil && v.validatePlain() != nil {
		return v, bad
	}
	return v, nil
}

func (v storedSecret) kind() credential.Kind { return v.Type }

func (v storedSecret) validatePlain() error {
	if v.Version != typedSecretVersion || v.Payload == nil || v.Type != v.Payload.Type || v.Schema != v.Payload.Schema || v.Bytes != v.Payload.Bytes() || v.Revision == 0 {
		return errors.New("typed secret metadata does not match its payload")
	}
	return v.Payload.Validate()
}

func (v storedSecret) publicBytes() int { return v.Bytes }

func (v storedSecret) headerValue(expected credential.Kind) (string, error) {
	if err := v.validatePlain(); err != nil {
		return "", err
	}
	return v.Payload.HeaderValue(expected)
}

func (v storedSecret) basicValue() (credential.BasicAuth, error) {
	if err := v.validatePlain(); err != nil {
		return credential.BasicAuth{}, err
	}
	if v.Payload == nil {
		return credential.BasicAuth{}, errors.New("HTTP Basic needs a Login secret")
	}
	return v.Payload.BasicValue()
}

func (v storedSecret) plaintext() ([]byte, error) {
	if err := v.validatePlain(); err != nil {
		return nil, err
	}
	return json.Marshal(v.Payload)
}

func (v storedSecret) associatedData() []byte {
	// Names and kinds cannot contain colons. Revision is integrity, not rollback proof.
	return []byte(fmt.Sprintf("scuro-secret-v2:%s:%d:%s:%d:%d:%d:%d", v.Name, v.Owner, v.Type, v.Schema, v.Revision, v.Bytes, v.Set))
}
