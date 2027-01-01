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

// validateSecretJSON rejects ambiguous keys before decoding the envelope. Bound
// depth and total bytes even when a private store file is damaged.
func validateSecretJSON(data []byte) error {
	if len(data) > maxStoredSecretBytes || !utf8.Valid(data) {
		return errors.New("invalid secret envelope")
	}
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

func decodeStoredSecret(data []byte, name string) (storedSecret, error) {
	bad := errors.New("invalid secret envelope")
	if err := validateSecretJSON(data); err != nil {
		return storedSecret{}, bad
	}
	// What a newer version of Scuro wrote is not damaged. See first what it
	// says of itself: the decoder below hides its reasons.
	var head struct {
		Version, Schema int
		Type            credential.Kind
	}
	if json.Unmarshal(data, &head) == nil {
		if err := cmp.Or(strictjson.Version(head.Version, typedSecretVersion), strictjson.Version(head.Schema, credential.Schema)); err != nil {
			return storedSecret{}, err
		}
		if head.Version == typedSecretVersion && head.Type != "" && !head.Type.Supported() {
			return storedSecret{}, &strictjson.NewerError{What: fmt.Sprintf("the secret type %q", head.Type)}
		}
	}
	var v storedSecret
	if err := strictjson.Stored(data, &v); err != nil {
		if strictjson.IsNewer(err) {
			return storedSecret{}, err
		}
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
