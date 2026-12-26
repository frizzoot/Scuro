// Package strictjson reads one JSON value and nothing else. The files and
// messages that Scuro checks have a fixed shape, so a field it does not know or
// text after the value is an error and not something to pass over.
package strictjson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// ErrTrailing is returned for anything but white space after the value.
var ErrTrailing = errors.New("text after the JSON value")

// Unmarshal decodes data into v.
func Unmarshal(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	// Not dec.More: it answers false for a stray "}" or "]".
	if _, err := dec.Token(); err != io.EOF {
		return ErrTrailing
	}
	return nil
}
