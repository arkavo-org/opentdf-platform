package access

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
)

// errPolicyJSON refuses a policy that is not strict JSON: the top level is not
// an object, an object repeats a member name, a member name matches a field of
// the policy types ignoring case but is not a name accepted for that field, or
// an object has two members that encoding/json would both read into one field. encoding/json keeps the last
// of repeated names and matches names to fields ignoring case, so without this
// a policy could be read here differently from an exact-match reader.
var errPolicyJSON = errors.New("policy is not strict JSON")

// policyShape is the member names accepted for the fields encoding/json
// decodes at one level of a policy, with the shape of each field's value (nil
// when the value is not decoded into a struct). For an array field it is the
// element's shape. Names that are equal ignoring case are spellings of one
// field: an object may use either, but not both.
type policyShape map[string]policyShape

// attributeShape accepts kasURL beside the Attribute field's own kasUrl: the
// Go SDK (sdk/manifest.go attributeObject) writes kasURL.
var attributeShape = policyShape{
	"attribute": nil, "pubKey": nil, "kasUrl": nil, "kasURL": nil, "tdf_spec_version": nil, "displayName": nil,
}

var policyTopShape = policyShape{
	"uuid": nil,
	"body": policyShape{"dataAttributes": attributeShape, "dissem": nil},
}

// checkStrictPolicyJSON walks raw once and refuses it unless the top level is
// an object, no object at any depth repeats a member name (compared after
// unescaping), every member name that encoding/json would match to a field of
// Policy, PolicyBody or Attribute is spelled exactly as one of the names the
// shape accepts for that field, and no object uses two spellings of one field.
func checkStrictPolicyJSON(raw []byte) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	tok, err := dec.Token()
	if err != nil {
		return errPolicyJSON
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return fmt.Errorf("%w: not an object", errPolicyJSON)
	}
	if err := walkObject(dec, policyTopShape); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: data after the object", errPolicyJSON)
	}
	return nil
}

// walkObject reads the members of an object whose '{' was just read, through
// its '}'.
func walkObject(dec *json.Decoder, shape policyShape) error {
	seen := make(map[string]bool)
	fields := make(map[string]bool) // fields given, by lower-case name
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return errPolicyJSON
		}
		name, ok := tok.(string)
		if !ok {
			return errPolicyJSON
		}
		if seen[name] {
			return fmt.Errorf("%w: repeated member", errPolicyJSON)
		}
		seen[name] = true
		if _, isField := shape[name]; isField {
			// Shape names are ASCII, so ToLower folds them as EqualFold does.
			field := strings.ToLower(name)
			if fields[field] {
				return fmt.Errorf("%w: field given twice", errPolicyJSON)
			}
			fields[field] = true
		} else {
			for field := range shape {
				if strings.EqualFold(name, field) {
					return fmt.Errorf("%w: member not spelled as its field", errPolicyJSON)
				}
			}
		}
		if err := walkValue(dec, shape[name]); err != nil {
			return err
		}
	}
	if _, err := dec.Token(); err != nil { // '}'
		return errPolicyJSON
	}
	return nil
}

// walkValue reads one value. Objects take shape, arrays pass it to each
// element, and scalars need nothing.
func walkValue(dec *json.Decoder, shape policyShape) error {
	tok, err := dec.Token()
	if err != nil {
		return errPolicyJSON
	}
	d, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch d {
	case '{':
		return walkObject(dec, shape)
	case '[':
		for dec.More() {
			if err := walkValue(dec, shape); err != nil {
				return err
			}
		}
		if _, err := dec.Token(); err != nil { // ']'
			return errPolicyJSON
		}
		return nil
	default:
		return errPolicyJSON
	}
}
