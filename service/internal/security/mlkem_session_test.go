package security

import (
	"crypto/mlkem"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMLKEM1024ClientKey(t *testing.T) {
	dk, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	pemKey := mlkem1024PublicKeyPEM(dk.EncapsulationKey().Bytes())

	e, ok, err := ParseMLKEM1024ClientKey(pemKey)
	require.NoError(t, err)
	require.True(t, ok)
	assert.Equal(t, MLKEMSchemeType, e.Type())
	assert.Equal(t, MLKEM1024KeyType, e.KeyType())
	assert.Nil(t, e.EphemeralKey())
	got, err := e.PublicKeyInPemFormat()
	require.NoError(t, err)
	assert.Equal(t, pemKey, got)

	// Round trip through the KAS's own mlkem-wrapped unwrap.
	dek := []byte("0123456789abcdef0123456789abcdef")
	wrapped, err := e.Encrypt(dek)
	require.NoError(t, err)
	local := StandardMLKEMCrypto{source: localMLKEMKey{dk: dk}}
	out, err := local.unwrap(t.Context(), wrapped)
	require.NoError(t, err)
	assert.Equal(t, dek, out)

	// Each wrap encapsulates afresh.
	again, err := e.Encrypt(dek)
	require.NoError(t, err)
	assert.NotEqual(t, wrapped, again)
}

func TestParseMLKEM1024ClientKeyOtherKeys(t *testing.T) {
	for name, key := range map[string]string{
		"empty":   "",
		"not PEM": "not a pem",
		"EC P-256": "-----BEGIN PUBLIC KEY-----\n" +
			"MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEw3E4ZQ3T0pSrYl3m5qYI6t6E8W8l\n" +
			"sVx7FqRZ0b6g4Kq2V5mN0sZ8o7XlYH3m2fYb4d6Wg7Xy1c0Ry2pq6k7Qbw==\n" +
			"-----END PUBLIC KEY-----\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, ok, err := ParseMLKEM1024ClientKey(key)
			require.NoError(t, err)
			assert.False(t, ok)
		})
	}

	dk, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	short := mlkem1024PublicKeyPEM(dk.EncapsulationKey().Bytes()[:64])
	_, ok, err := ParseMLKEM1024ClientKey(short)
	assert.True(t, ok)
	require.ErrorIs(t, err, ErrMLKEMKey)
}

var _ ocrypto.PublicKeyEncryptor = (*MLKEM1024Encryptor)(nil)
