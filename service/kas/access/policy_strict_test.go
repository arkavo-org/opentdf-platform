package access

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const strictUUID = "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b"

func b64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

func TestDecodePolicy_StrictJSON_Refused(t *testing.T) {
	u := `"` + strictUUID + `"`
	attr := `{"attribute":"https://e.example/attr/a/value/b"}`
	for _, bad := range []string{
		// Not an object.
		`null`, `[]`, `"x"`, `7`, `true`, `[{"uuid":` + u + `}]`,
		// A repeated member, at the top and deep down.
		`{"uuid":` + u + `,"uuid":` + u + `}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[` + attr + `],"dataAttributes":[]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","attribute":"b"}]}}`,
		`{"uuid":` + u + `,"x":{"y":[{"z":{"k":1,"k":2}}]}}`,
		// The same name once unescaped (JSON escape \u0075 is "u").
		`{"uuid":` + u + `,"\u0075uid":` + u + `}`,
		// A member Go would match to a field, not spelled as the field.
		`{"Uuid":` + u + `}`,
		`{"uuid":` + u + `,"UUID":` + u + `}`,
		`{"uuid":` + u + `,"Body":{}}`,
		`{"uuid":` + u + `,"body":{"DataAttributes":[]}}`,
		`{"uuid":` + u + `,"body":{"Dissem":[]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"Attribute":"a"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","KASURL":"x"}]}}`,
		// JSON escapes for long s (U+017F) and the Kelvin sign (U+212A),
		// which Go folds with s and k.
		`{"uuid":` + u + `,"body":{"dataAttribute\u017f":[]}}`,
		`{"uuid":` + u + `,"body":{"di\u017f\u017fem":[]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","pub\u212Aey":"x"}]}}`,
	} {
		_, err := decodePolicy(b64(bad))
		require.ErrorIs(t, err, errPolicyJSON, bad)
	}
	// Not JSON at all keeps encoding/json's syntax error.
	for _, notJSON := range []string{``, `{"uuid":` + u + `} {}`, `{"uuid":`} {
		_, err := decodePolicy(b64(notJSON))
		require.Error(t, err, notJSON)
		require.NotErrorIs(t, err, errPolicyJSON, notJSON)
	}
}

func TestDecodePolicy_StrictJSON_Accepted(t *testing.T) {
	u := `"` + strictUUID + `"`
	for _, ok := range []string{
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"https://e.example/attr/a/value/b","displayName":"b","kasUrl":"https://k.example","pubKey":"p","tdf_spec_version":"4.3.0"}],"dissem":["a@e.example"]}}`,
		// Members that are no field: any spelling, at any level.
		`{"uuid":` + u + `,"arkavo:components":[{"id":"video","ID":"x"}],"body":{"dataAttributes":[],"dissem":[],"extra":{"a":1,"A":2}}}`,
		// JSON escapes for dotless and dotted i: not in the orbit of "i".
		`{"uuid":` + u + `,"uu\u0131d":"x","uu\u0130d":"y","body":{}}`,
		// Deep nesting under a member that is no field.
		`{"uuid":` + u + `,"n":` + strings.Repeat(`{"a":[`, 50) + `1` + strings.Repeat(`]}`, 50) + `}`,
	} {
		p, err := decodePolicy(b64(ok))
		require.NoError(t, err, ok)
		require.Equal(t, strictUUID, p.UUID.String())
	}
}
