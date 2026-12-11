package access

import (
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	otdf "github.com/opentdf/platform/sdk"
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
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasurl":"x"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","KasUrl":"x"}]}}`,
		// Both accepted spellings of the KAS URL field, in either order, and
		// one of them repeated.
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasUrl":"x","kasURL":"y"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasURL":"y","kasUrl":"x"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasURL":"y","kasURL":"x"}]}}`,
		// Both spellings once unescaped (JSON escape \u0055 is "U").
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasUrl":"x","kas\u0055RL":"y"}]}}`,
		// JSON escapes for long s (U+017F) and the Kelvin sign (U+212A),
		// which Go folds with s and k.
		`{"uuid":` + u + `,"body":{"dataAttribute\u017f":[]}}`,
		`{"uuid":` + u + `,"body":{"di\u017f\u017fem":[]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","pub\u212Aey":"x"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","\u212AasURL":"x"}]}}`,
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","ka\u017fURL":"x"}]}}`,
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
		// The Go SDK's spelling of the KAS URL field.
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"https://e.example/attr/a/value/b","displayName":"","isDefault":false,"pubKey":"","kasURL":"https://k.example"}],"dissem":[]}}`,
		// One spelling per entry: each entry may use either.
		`{"uuid":` + u + `,"body":{"dataAttributes":[{"attribute":"a","kasUrl":"x"},{"attribute":"b","kasURL":"y"},{"attribute":"c","kasURL":"z"}]}}`,
		// Both spellings in an object that is no attribute entry.
		`{"uuid":` + u + `,"extra":{"kasUrl":"x","kasURL":"y"},"body":{}}`,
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

// TestDecodePolicy_SDKPolicyObject decodes a policy as the Go SDK marshals it,
// so the strict check stays in step with the SDK's member names.
func TestDecodePolicy_SDKPolicyObject(t *testing.T) {
	var po otdf.PolicyObject
	// attributeObject is unexported: start from one zero-valued entry.
	require.NoError(t, json.Unmarshal([]byte(`{"body":{"dataAttributes":[{}]}}`), &po))
	po.UUID = strictUUID
	po.Body.DataAttributes[0].Attribute = "https://e.example/attr/a/value/b"
	po.Body.DataAttributes[0].DisplayName = "b"
	po.Body.DataAttributes[0].KasURL = "https://k.example"
	po.Body.Dissem = []string{"a@e.example"}
	raw, err := json.Marshal(po)
	require.NoError(t, err)

	p, err := decodePolicy(base64.StdEncoding.EncodeToString(raw))
	require.NoError(t, err, string(raw))
	require.Equal(t, strictUUID, p.UUID.String())
	require.Len(t, p.Body.DataAttributes, 1)
	require.Equal(t, "https://e.example/attr/a/value/b", p.Body.DataAttributes[0].URI)
	require.Equal(t, "https://k.example", p.Body.DataAttributes[0].ProviderURI)
	require.Equal(t, []string{"a@e.example"}, p.Body.Dissem)
}
