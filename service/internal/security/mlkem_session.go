package security

import (
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/opentdf/platform/lib/ocrypto"
)

// MLKEMSchemeType is the scheme of an `mlkem-wrapped` key. It matches
// upstream opentdf/platform's ocrypto.MLKEM.
const MLKEMSchemeType ocrypto.SchemeType = "mlkem-wrapped"

// MLKEM1024KeyType names an ML-KEM-1024 key, as upstream's ocrypto.MLKEM1024Key.
const MLKEM1024KeyType ocrypto.KeyType = "mlkem:1024"

// MLKEM1024Encryptor wraps keys to a client's ML-KEM-1024 session key, for a
// rewrap whose clientPublicKey is ML-KEM-1024 (TDF-JSON draft-01 §3.4). Each
// call encapsulates afresh and returns the `mlkem-wrapped` DER envelope, the
// same format as an `mlkem-wrapped` key access object: the 32-byte ML-KEM
// shared secret is the AES-256-GCM key, with no KDF and empty AAD. There is no
// session public key; the client opens the envelope with its own private key.
type MLKEM1024Encryptor struct {
	ek *mlkem.EncapsulationKey1024
}

var _ ocrypto.PublicKeyEncryptor = (*MLKEM1024Encryptor)(nil)

// ParseMLKEM1024ClientKey reads a PEM SPKI public key. It reports ok false,
// with no error, for a key that is not ML-KEM-1024 SPKI, so the caller can
// try the RSA and EC parsers. A key under the ML-KEM-1024 OID that is
// malformed is an error.
func ParseMLKEM1024ClientKey(publicKeyPEM string) (*MLKEM1024Encryptor, bool, error) {
	block, _ := pem.Decode([]byte(publicKeyPEM))
	if block == nil {
		return nil, false, nil
	}
	if !isMLKEM1024SPKI(block.Bytes) {
		return nil, false, nil
	}
	raw, err := parseMLKEM1024SPKI(block.Bytes)
	if err != nil {
		return nil, true, err
	}
	ek, err := mlkem.NewEncapsulationKey1024(raw)
	if err != nil {
		return nil, true, errors.Join(ErrMLKEMKey, err)
	}
	return &MLKEM1024Encryptor{ek: ek}, true, nil
}

// isMLKEM1024SPKI reports whether der is an SPKI under id-alg-ml-kem-1024.
func isMLKEM1024SPKI(der []byte) bool {
	var s kemSPKI
	rest, err := asn1.Unmarshal(der, &s)
	return err == nil && len(rest) == 0 && s.Algorithm.Algorithm.Equal(OIDMLKEM1024)
}

// Encrypt wraps data (a DEK) in an `mlkem-wrapped` envelope.
func (e *MLKEM1024Encryptor) Encrypt(data []byte) ([]byte, error) {
	sharedSecret, ciphertext := e.ek.Encapsulate()
	gcm, err := ocrypto.NewAESGcm(sharedSecret)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.NewAESGcm failed: %w", err)
	}
	encryptedDEK, err := gcm.Encrypt(data) // nonce ‖ ciphertext ‖ tag
	if err != nil {
		return nil, fmt.Errorf("AES-GCM encrypt of DEK failed: %w", err)
	}
	return asn1.Marshal(mlkemEnvelope{KEMCiphertext: ciphertext, EncryptedDEK: encryptedDEK})
}

// PublicKeyInPemFormat returns the client's ML-KEM-1024 public key.
func (e *MLKEM1024Encryptor) PublicKeyInPemFormat() (string, error) {
	return mlkem1024PublicKeyPEM(e.ek.Bytes()), nil
}

func (e *MLKEM1024Encryptor) Type() ocrypto.SchemeType { return MLKEMSchemeType }

func (e *MLKEM1024Encryptor) KeyType() ocrypto.KeyType { return MLKEM1024KeyType }

// EphemeralKey is nil: a KEM wrap has no ephemeral public key.
func (e *MLKEM1024Encryptor) EphemeralKey() []byte { return nil }

func (e *MLKEM1024Encryptor) Metadata() (map[string]string, error) {
	return map[string]string{}, nil
}
