package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"

	"scuro/internal/strictjson"
	"scuro/internal/textsafe"
)

// maxDepth bounds JSON nesting. The schema itself is at most four levels
// deep; anything deeper is not a policy.
const maxDepth = 8

// Parse decodes and validates a policy document.
//
// On top of encoding/json with DisallowUnknownFields it rejects:
// documents over MaxSize, invalid UTF-8, duplicate object keys, keys that
// are not lowercase ASCII snake_case (encoding/json matches field names
// case-insensitively, so "Version" would otherwise be accepted), nesting
// deeper than maxDepth, and anything after the top-level object.
func Parse(data []byte) (*Policy, error) {
	var p Policy
	if err := decodeDocument(data, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if err := Validate(&p); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseStored is Parse for a policy that Scuro checked before it saved it. What
// this build does not know in it is a strictjson.NewerError. That comes first,
// because Parse can refuse such a policy for another reason.
func ParseStored(data []byte) (*Policy, error) {
	if v := strictjson.VersionIn(data, "version"); v > Version {
		return nil, &strictjson.NewerError{What: fmt.Sprintf("policy version %d", v)}
	}
	if err := strictjson.Stored(data, new(Policy)); strictjson.IsNewer(err) {
		return nil, err
	}
	return Parse(data)
}

// Policies and projects use the same strict JSON rules.
func decodeDocument(data []byte, dst any) error {
	if len(data) > MaxSize {
		return fmt.Errorf("document is %d bytes, limit is %d", len(data), MaxSize)
	}
	if !utf8.Valid(data) {
		return errors.New("document is not valid UTF-8")
	}
	if err := checkStructure(data); err != nil {
		return err
	}

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// Rename returns the policy text with its name set to name, checked. Only the
// top-level "name" changes. Every other field keeps its value, and the fields
// are written in a fixed order.
func Rename(text []byte, name string) ([]byte, error) {
	if _, err := Parse(text); err != nil {
		return nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(text, &doc); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	n, err := json.Marshal(name)
	if err != nil {
		return nil, err
	}
	doc["name"] = n
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, err
	}
	out = append(out, '\n')
	p, err := Parse(out)
	if err != nil {
		return nil, err
	}
	if p.Name != name {
		return nil, fmt.Errorf("policy: the renamed policy is named %q", p.Name)
	}
	return out, nil
}

// ForNewVM is a template's policy for a new VM: named after the VM's
// hostname, and naming the image the VM boots, so that a saved copy makes
// the same VM again. An empty image keeps the template's image.name.
func ForNewVM(text []byte, name, image string) ([]byte, error) {
	out, err := Rename(text, name)
	if err != nil || image == "" {
		return out, err
	}
	return SetImageName(out, image)
}

// SetImageName returns text with image.name set to image, keeping the rest
// of the policy. An empty image removes image.name.
func SetImageName(text []byte, image string) ([]byte, error) {
	out, p, err := setSectionField(text, "image", "name", image)
	if err == nil && p.Image.Name != image {
		err = fmt.Errorf("policy: the image name is %q", p.Image.Name)
	}
	return out, err
}

// SetBootDisk returns text with boot.disk set to mode, keeping the rest of
// the policy. An empty mode removes boot.disk.
func SetBootDisk(text []byte, mode string) ([]byte, error) {
	out, p, err := setSectionField(text, "boot", "disk", mode)
	if err == nil && p.Boot.Disk != mode {
		err = fmt.Errorf("policy: boot.disk is %q", p.Boot.Disk)
	}
	return out, err
}

// setSectionField sets the string field key of the top-level object
// section, or removes it when value is empty, and checks the result.
func setSectionField(text []byte, section, key, value string) ([]byte, *Policy, error) {
	if _, err := Parse(text); err != nil {
		return nil, nil, err
	}
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(text, &doc); err != nil {
		return nil, nil, fmt.Errorf("policy: %w", err)
	}
	fields := map[string]json.RawMessage{}
	if raw, ok := doc[section]; ok {
		if err := json.Unmarshal(raw, &fields); err != nil {
			return nil, nil, fmt.Errorf("policy: %s: %w", section, err)
		}
	}
	if value == "" {
		delete(fields, key)
	} else {
		v, err := json.Marshal(value)
		if err != nil {
			return nil, nil, err
		}
		fields[key] = v
	}
	raw, err := json.Marshal(fields)
	if err != nil {
		return nil, nil, err
	}
	doc[section] = raw
	out, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return nil, nil, err
	}
	out = append(out, '\n')
	p, err := Parse(out)
	if err != nil {
		return nil, nil, err
	}
	return out, p, nil
}

// Load reads and parses a policy file, refusing to read more than MaxSize.
func Load(path string) (*Policy, error) {
	p, _, err := Read(path)
	return p, err
}

// Read is Load that also returns the exact bytes it parsed, so a caller that
// passes the document on sends what it checked.
func Read(path string) (*Policy, []byte, error) {
	data, err := readDocument(path)
	if err != nil {
		return nil, nil, err
	}
	p, err := Parse(data)
	if err != nil {
		// The path is one line of plain text, so it cannot add lines or
		// rows to the message, or control the terminal that shows it.
		return nil, nil, fmt.Errorf("%s: %w", textsafe.Line(path), err)
	}
	return p, data, nil
}

func readDocument(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return io.ReadAll(io.LimitReader(f, MaxSize+1))
}

// checkStructure walks the token stream once to enforce the rules that
// encoding/json does not: a single top-level object, unique keys, key
// spelling and depth.
func checkStructure(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()

	var stack []*frame

	first := true
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		if first {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return errors.New("top level must be a JSON object")
			}
		} else if len(stack) == 0 {
			return errors.New("unexpected data after the policy object")
		}
		first = false

		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}

		// Object keys arrive as strings when the enclosing object expects one.
		if top != nil && top.object && top.expectKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				markValueDone(stack)
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return errors.New("malformed object")
			}
			if !validKey(key) {
				return fmt.Errorf("key %q is not lowercase snake_case", key)
			}
			if _, dup := top.keys[key]; dup {
				return fmt.Errorf("duplicate key %q", key)
			}
			top.keys[key] = struct{}{}
			top.expectKey = false
			continue
		}

		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{', '[':
				if len(stack) >= maxDepth {
					return fmt.Errorf("nesting deeper than %d", maxDepth)
				}
				f := &frame{object: d == '{', expectKey: d == '{'}
				if f.object {
					f.keys = make(map[string]struct{})
				}
				stack = append(stack, f)
			case ']':
				stack = stack[:len(stack)-1]
				markValueDone(stack)
			}
		default:
			if tok == nil {
				return errors.New("null is not allowed. Omit the field instead")
			}
			markValueDone(stack)
		}
	}
	if len(stack) != 0 || first {
		return errors.New("truncated document")
	}
	return nil
}

// markValueDone records that the enclosing object's current value is
// complete, so the next token must be a key.
func markValueDone(stack []*frame) {
	if n := len(stack); n > 0 && stack[n-1].object {
		stack[n-1].expectKey = true
	}
}

type frame struct {
	object    bool
	keys      map[string]struct{}
	expectKey bool
}

func validKey(k string) bool {
	if k == "" || len(k) > 64 {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		switch {
		case c >= 'a' && c <= 'z':
		case c == '_' && i > 0:
		case c >= '0' && c <= '9' && i > 0:
		default:
			return false
		}
	}
	return true
}
