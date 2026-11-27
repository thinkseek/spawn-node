package device

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"
)

// ErrInvalid wraps every rejection at the parse or marshal boundary.
var ErrInvalid = errors.New("android_gui: invalid")

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// marshal writes the canonical encoding: compact JSON whose strings escape
// only `"`, `\`, and the C0 controls (\b \f \n \r \t, the others as
// \u00xx in lowercase hex); everything else, `<>&`, U+007F and U+2028/U+2029
// included, is raw UTF-8. That is kotlinx.serialization's encoding, so Go
// and Kotlin write the same bytes for the same value.
func marshal(v any) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return rawLineSeparators(bytes.TrimSuffix(b.Bytes(), []byte{'\n'})), nil
}

// rawLineSeparators turns encoding/json's \u2028 and \u2029 escapes back into
// the raw characters. Escapes are read in pairs, so the `\\` of an escaped
// backslash is never taken for the start of one.
func rawLineSeparators(b []byte) []byte {
	if !bytes.Contains(b, []byte(`\u202`)) {
		return b
	}
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 == len(b) {
			out = append(out, b[i])
			continue
		}
		if b[i+1] == 'u' && i+5 < len(b) && string(b[i+2:i+5]) == "202" && (b[i+5] == '8' || b[i+5] == '9') {
			out = utf8.AppendRune(out, 0x2020+rune(b[i+5]-'0'))
			i += 5
			continue
		}
		out = append(out, b[i], b[i+1])
		i++
	}
	return out
}

// checkText refuses input that is not UTF-8 or that escapes a lone UTF-16
// surrogate (encoding/json would turn either into U+FFFD silently).
// Backslashes only occur inside strings in JSON the decoder accepts, so the
// scan needs no string state; anything else malformed the decoder refuses.
func checkText(b []byte) error {
	if !utf8.Valid(b) {
		return invalid("input is not UTF-8")
	}
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		i++
		if i == len(b) || b[i] != 'u' {
			continue
		}
		r, ok := hex4(b, i+1)
		if !ok {
			continue
		}
		i += 4
		switch {
		case 0xDC00 <= r && r <= 0xDFFF:
			return invalid("lone surrogate escape \\u%04x", r)
		case 0xD800 <= r && r <= 0xDBFF:
			lo, ok := rune(0), false
			if i+6 < len(b) && b[i+1] == '\\' && b[i+2] == 'u' {
				lo, ok = hex4(b, i+3)
			}
			if !ok || lo < 0xDC00 || lo > 0xDFFF {
				return invalid("lone surrogate escape \\u%04x", r)
			}
			i += 6
		}
	}
	return nil
}

func hex4(b []byte, at int) (rune, bool) {
	if at+4 > len(b) {
		return 0, false
	}
	var r rune
	for _, c := range b[at : at+4] {
		switch {
		case '0' <= c && c <= '9':
			r = r<<4 | rune(c-'0')
		case 'a' <= c && c <= 'f':
			r = r<<4 | rune(c-'a'+10)
		case 'A' <= c && c <= 'F':
			r = r<<4 | rune(c-'A'+10)
		default:
			return 0, false
		}
	}
	return r, true
}

// object is one JSON object read strictly: duplicate keys, null values and
// trailing data are refused.
type object map[string]json.RawMessage

func readObject(b []byte) (object, error) {
	if err := checkText(b); err != nil {
		return nil, err
	}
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
	return integer(k, string(o[k]))
}

// integer reads a JSON number that is a 32-bit integer in canonical form:
// no fraction, no exponent, no "-0".
func integer(k, raw string) (int, error) {
	n, err := strconv.ParseInt(raw, 10, 32)
	if err != nil || raw == "-0" {
		return 0, invalid("key %q: want a 32-bit integer, got %.32s", k, raw)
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
