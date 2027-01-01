package strictjson

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// NewerError says that this build does not know a file that Scuro itself
// wrote: a newer version made it. Such a file is good, so nothing may replace
// or remove it, and no message may advise that.
type NewerError struct {
	What string // what this build does not know
}

const newer = "it is probably from a newer version of Scuro"

func (e *NewerError) Error() string { return newer + ", with " + e.What }

// SaysNewer reports whether the text of an error, such as one that came from
// another process, has a NewerError in it.
func SaysNewer(text string) bool { return strings.Contains(text, newer) }

// Stored decodes a file that only Scuro writes. A field that this build does
// not know is a NewerError. Use Unmarshal for a file that people write, where
// such a field is most likely a mistake.
func Stored(data []byte, v any) error {
	return Newer(Unmarshal(data, v))
}

// StoredVersion is Stored for a file with its format version in field. A version
// later than known is a NewerError, whatever else is wrong: a later format can
// differ in everything but that field.
func StoredVersion(data []byte, v any, field string, known int) error {
	if err := Version(VersionIn(data, field), known); err != nil {
		return err
	}
	return Stored(data, v)
}

// VersionIn returns the number in field of the JSON object data, or 0 when
// there is none.
func VersionIn(data []byte, field string) int {
	var fields map[string]json.RawMessage
	var n int
	if json.Unmarshal(data, &fields) != nil || json.Unmarshal(fields[field], &n) != nil {
		return 0
	}
	return n
}

// Newer returns a NewerError in place of an error about a field that the
// target of the decoder does not have, and any other error as it is.
func Newer(err error) error {
	if err == nil {
		return nil
	}
	// encoding/json has no type for this error.
	if _, field, ok := strings.Cut(err.Error(), "json: unknown field "); ok {
		return &NewerError{What: "the unknown field " + field}
	}
	return err
}

// IsNewer reports whether err is or wraps a NewerError.
func IsNewer(err error) bool {
	var e *NewerError
	return errors.As(err, &e)
}

// Version returns a NewerError when the format of a file is later than known,
// the latest one that this build reads.
func Version(got, known int) error {
	if got <= known {
		return nil
	}
	return &NewerError{What: fmt.Sprintf("format version %d", got)}
}
