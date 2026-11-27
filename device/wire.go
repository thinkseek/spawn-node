package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
)

// ErrInvalid wraps every rejection at the parse or marshal boundary.
var ErrInvalid = errors.New("android_gui: invalid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// marshal writes compact JSON without HTML escaping, so Go and Kotlin
// (kotlinx.serialization) produce the same bytes for the same value.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(b.Bytes(), []byte{'\n'}), nil
}

// object is one JSON object read strictly: duplicate keys, null values and
// trailing data are refused.
type object map[string]json.RawMessage

func readObject(b []byte) (object, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, invalid("want a JSON object")
	}
	o := object{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return nil, invalid("malformed object: %v", err)
		}
		k := t.(string)
		if _, dup := o[k]; dup {
			return nil, invalid("duplicate key %q", k)
		}
		var v json.RawMessage
		if err := dec.Decode(&v); err != nil {
			return nil, invalid("key %q: %v", k, err)
		}
		if string(v) == "null" {
			return nil, invalid("key %q is null", k)
		}
		o[k] = v
	}
	if _, err := dec.Token(); err != nil {
		return nil, invalid("malformed object: %v", err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, invalid("trailing data after the object")
	}
	return o, nil
}

// keys checks that o holds every required key and nothing outside
// required ∪ optional: one variant's fields can never ride along with
// another's.
func (o object) keys(required, optional []string) error {
	allowed := map[string]bool{}
	for _, k := range required {
		if _, ok := o[k]; !ok {
			return invalid("missing key %q", k)
		}
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k := range o {
		if !allowed[k] {
			return invalid("unexpected key %q", k)
		}
	}
	return nil
}

func (o object) str(k string) (string, error) {
	var s string
	if err := json.Unmarshal(o[k], &s); err != nil {
		return "", invalid("key %q: want a string", k)
	}
	return s, nil
}

func (o object) integer(k string) (int, error) {
	var n int64
	if err := json.Unmarshal(o[k], &n); err != nil {
		return 0, invalid("key %q: want an integer", k)
	}
	if n < -1<<31 || n > 1<<31-1 {
		return 0, invalid("key %q: out of range", k)
	}
	return int(n), nil
}

func (o object) strings(k string) ([]string, error) {
	var s []string
	if err := json.Unmarshal(o[k], &s); err != nil {
		return nil, invalid("key %q: want an array of strings", k)
	}
	if s == nil {
		s = []string{}
	}
	return s, nil
}

var (
	nodeIDRe  = regexp.MustCompile(`^[A-Za-z0-9._:/-]{1,128}$`)
	packageRe = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$`)
)

func checkNodeID(id string) error {
	if !nodeIDRe.MatchString(id) {
		return invalid("node_id %q: want 1-128 of [A-Za-z0-9._:/-]", id)
	}
	return nil
}

func checkPackage(p string) error {
	if len(p) > MaxPackageBytes || !packageRe.MatchString(p) {
		return invalid("package_name %q: not an Android package name", p)
	}
	return nil
}
