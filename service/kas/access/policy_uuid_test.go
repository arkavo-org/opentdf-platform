package access

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func policyBody(uuid string) string {
	return base64.StdEncoding.EncodeToString([]byte(`{"uuid":"` + uuid + `","body":{"dataAttributes":[],"dissem":[]}}`))
}

func TestDecodePolicy_UUIDMustBeHyphenated(t *testing.T) {
	for _, ok := range []string{
		"3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
		"3F1C9E2A-7B4D-4E8F-9A21-5C6D7E8F9A0B",
	} {
		p, err := decodePolicy(policyBody(ok))
		require.NoError(t, err, ok)
		assert.Equal(t, "3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b", p.UUID.String())
	}
	for _, bad := range []string{
		"",
		"3f1c9e2a7b4d4e8f9a215c6d7e8f9a0b",
		"{3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b}",
		"urn:uuid:3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
		"3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0g",
		"3f1c9e2a7-b4d-4e8f-9a21-5c6d7e8f9a0b",
		" 3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0",
	} {
		_, err := decodePolicy(policyBody(bad))
		require.ErrorIs(t, err, errPolicyUUIDShape, bad)
	}
	// A policy with no uuid at all is refused too.
	_, err := decodePolicy(base64.StdEncoding.EncodeToString([]byte(`{"body":{}}`)))
	require.ErrorIs(t, err, errPolicyUUIDShape)
}
