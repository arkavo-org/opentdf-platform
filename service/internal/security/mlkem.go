package security

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/opentdf/platform/lib/ocrypto"
)

// ML-KEM-1024 (FIPS 203) sizes, in bytes.
const (
	mlkem1024PublicKeySize  = 1568 // encapsulation key
	mlkem1024SeedSize       = 64   // decapsulation key seed (d || z)
	mlkem1024CiphertextSize = 1568
	mlkemSharedSecretSize   = 32

	kmsStartupTimeout = 30 * time.Second
)

// OIDMLKEM1024 is the NIST-assigned OID for ML-KEM-1024
// (id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3).
var OIDMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

var (
	ErrMLKEMEnvelope = errors.New("invalid mlkem-wrapped key")
	ErrMLKEMKey      = errors.New("invalid ML-KEM-1024 key")
)

// mlkemEnvelope is the wire format of an `mlkem-wrapped` KAO's wrapped key.
// It matches upstream opentdf/platform's kemEnvelope and the Arkavo SDKs.
type mlkemEnvelope struct {
	KEMCiphertext []byte `asn1:"tag:0"`
	EncryptedDEK  []byte `asn1:"tag:1"`
}

type kemAlgorithmIdentifier struct {
	Algorithm asn1.ObjectIdentifier
}

type kemSPKI struct {
	Algorithm kemAlgorithmIdentifier
	PublicKey asn1.BitString
}

// kemPKCS8 mirrors RFC 5958 OneAsymmetricKey v1, with the private key held
// as the ML-KEM seed in a [0] IMPLICIT OCTET STRING (the upstream format).
type kemPKCS8 struct {
	Version    int
	Algorithm  kemAlgorithmIdentifier
	PrivateKey []byte
}

// mlkemDecapsulator recovers the ML-KEM shared secret for a KEM ciphertext.
// The AWS KMS implementation never exposes the private key to this process.
type mlkemDecapsulator interface {
	Decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// StandardMLKEMCrypto is an ML-KEM-1024 KAS key. Its private half lives either
// in AWS KMS (KMSKeyID set) or in a local PKCS#8 seed file (Private set).
type StandardMLKEMCrypto struct {
	KeyPairInfo
	publicKeyPEM string
	decapsulator mlkemDecapsulator
}

// kmsAPI is the subset of the AWS KMS client this package uses.
type kmsAPI interface {
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Decapsulate(ctx context.Context, params *kms.DecapsulateInput, optFns ...func(*kms.Options)) (*kms.DecapsulateOutput, error)
}

type kmsDecapsulator struct {
	client kmsAPI
	keyID  string
}

func (d kmsDecapsulator) Decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error) {
	out, err := d.client.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      aws.String(d.keyID),
		EncapsulationAlgorithm:     kmstypes.EncapsulationAlgorithmSpecMlKem,
		SharedSecretCiphertextBlob: ciphertext,
	})
	if err != nil {
		return nil, fmt.Errorf("kms decapsulate failed: %w", err)
	}
	return out.SharedSecret, nil
}

type localMLKEMDecapsulator struct {
	dk *mlkem.DecapsulationKey1024
}

func (d localMLKEMDecapsulator) Decapsulate(_ context.Context, ciphertext []byte) ([]byte, error) {
	ss, err := d.dk.Decapsulate(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("mlkem1024 decapsulate failed: %w", err)
	}
	return ss, nil
}

// newKMSClient builds a KMS client in the key's region, using the default
// AWS credential chain (environment, shared config, instance role).
var newKMSClient = func(ctx context.Context, keyID string) (kmsAPI, error) {
	var opts []func(*awsconfig.LoadOptions) error
	if a, err := arn.Parse(keyID); err == nil && a.Region != "" {
		opts = append(opts, awsconfig.WithRegion(a.Region))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return nil, fmt.Errorf("aws config load failed: %w", err)
	}
	return kms.NewFromConfig(cfg), nil
}

func loadMLKEMKey(k KeyPairInfo) (StandardMLKEMCrypto, error) {
	switch {
	case k.KMSKeyID != "" && k.Private != "":
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: set only one of kms_key_id and private", k.KID)
	case k.KMSKeyID != "":
		ctx, cancel := context.WithTimeout(context.Background(), kmsStartupTimeout)
		defer cancel()
		client, err := newKMSClient(ctx, k.KMSKeyID)
		if err != nil {
			return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: %w", k.KID, err)
		}
		return loadKMSMLKEMKey(ctx, k, client)
	case k.Private != "":
		return loadLocalMLKEMKey(k)
	default:
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: ML-KEM key needs kms_key_id or private", k.KID)
	}
}

// loadKMSMLKEMKey checks that the KMS key is an ML-KEM-1024 decapsulation key
// and caches its public key. It fails at startup rather than at first rewrap.
func loadKMSMLKEMKey(ctx context.Context, k KeyPairInfo, client kmsAPI) (StandardMLKEMCrypto, error) {
	out, err := client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(k.KMSKeyID)})
	if err != nil {
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: kms get public key failed: %w", k.KID, err)
	}
	if out.KeySpec != kmstypes.KeySpecMlKem1024 {
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: kms key spec is %q, want %q: %w", k.KID, out.KeySpec, kmstypes.KeySpecMlKem1024, ErrMLKEMKey)
	}
	if out.KeyUsage != kmstypes.KeyUsageTypeEncapsulateDecapsulate {
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: kms key usage is %q, want %q: %w", k.KID, out.KeyUsage, kmstypes.KeyUsageTypeEncapsulateDecapsulate, ErrMLKEMKey)
	}
	raw, err := parseMLKEM1024SPKI(out.PublicKey)
	if err != nil {
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: %w", k.KID, err)
	}
	return StandardMLKEMCrypto{
		KeyPairInfo:  k,
		publicKeyPEM: mlkem1024PublicKeyPEM(raw),
		decapsulator: kmsDecapsulator{client: client, keyID: k.KMSKeyID},
	}, nil
}

func loadLocalMLKEMKey(k KeyPairInfo) (StandardMLKEMCrypto, error) {
	privatePEM, err := os.ReadFile(k.Private)
	if err != nil {
		return StandardMLKEMCrypto{}, fmt.Errorf("failed to read private key file [%s]: %w", k.Private, err)
	}
	dk, err := parseMLKEM1024PrivatePEM(privatePEM)
	if err != nil {
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: %w", k.KID, err)
	}
	return StandardMLKEMCrypto{
		KeyPairInfo:  k,
		publicKeyPEM: mlkem1024PublicKeyPEM(dk.EncapsulationKey().Bytes()),
		decapsulator: localMLKEMDecapsulator{dk: dk},
	}, nil
}

// unwrap recovers the DEK from an `mlkem-wrapped` envelope. The 32-byte
// ML-KEM shared secret is the AES-256-GCM key, with no KDF, as upstream does.
func (k StandardMLKEMCrypto) unwrap(ctx context.Context, wrapped []byte) ([]byte, error) {
	var env mlkemEnvelope
	rest, err := asn1.Unmarshal(wrapped, &env)
	if err != nil {
		return nil, errors.Join(ErrMLKEMEnvelope, err)
	}
	if len(rest) != 0 {
		return nil, fmt.Errorf("%w: %d trailing bytes", ErrMLKEMEnvelope, len(rest))
	}
	if len(env.KEMCiphertext) != mlkem1024CiphertextSize {
		return nil, fmt.Errorf("%w: ciphertext is %d bytes, want %d", ErrMLKEMEnvelope, len(env.KEMCiphertext), mlkem1024CiphertextSize)
	}
	ss, err := k.decapsulator.Decapsulate(ctx, env.KEMCiphertext)
	if err != nil {
		return nil, err
	}
	if len(ss) != mlkemSharedSecretSize {
		return nil, fmt.Errorf("ML-KEM shared secret is %d bytes, want %d", len(ss), mlkemSharedSecretSize)
	}
	gcm, err := ocrypto.NewAESGcm(ss)
	if err != nil {
		return nil, fmt.Errorf("ocrypto.NewAESGcm failed: %w", err)
	}
	dek, err := gcm.Decrypt(env.EncryptedDEK)
	if err != nil {
		return nil, fmt.Errorf("AES-GCM decrypt of DEK failed: %w", err)
	}
	return dek, nil
}

func parseMLKEM1024SPKI(der []byte) ([]byte, error) {
	var s kemSPKI
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: not an SPKI", ErrMLKEMKey)
	}
	if !s.Algorithm.Algorithm.Equal(OIDMLKEM1024) {
		return nil, fmt.Errorf("%w: SPKI algorithm %s is not ML-KEM-1024", ErrMLKEMKey, s.Algorithm.Algorithm)
	}
	raw := s.PublicKey.RightAlign()
	if len(raw) != mlkem1024PublicKeySize {
		return nil, fmt.Errorf("%w: public key is %d bytes, want %d", ErrMLKEMKey, len(raw), mlkem1024PublicKeySize)
	}
	if _, err := mlkem.NewEncapsulationKey1024(raw); err != nil {
		return nil, errors.Join(ErrMLKEMKey, err)
	}
	return raw, nil
}

func parseMLKEM1024PrivatePEM(data []byte) (*mlkem.DecapsulationKey1024, error) {
	block, _ := pem.Decode(data)
	if block == nil || !strings.Contains(block.Type, "PRIVATE KEY") {
		return nil, fmt.Errorf("%w: no PRIVATE KEY PEM block", ErrMLKEMKey)
	}
	var p kemPKCS8
	rest, err := asn1.Unmarshal(block.Bytes, &p)
	if err != nil || len(rest) != 0 {
		return nil, fmt.Errorf("%w: not PKCS#8", ErrMLKEMKey)
	}
	if !p.Algorithm.Algorithm.Equal(OIDMLKEM1024) {
		return nil, fmt.Errorf("%w: PKCS#8 algorithm %s is not ML-KEM-1024", ErrMLKEMKey, p.Algorithm.Algorithm)
	}
	var seed []byte
	innerRest, err := asn1.UnmarshalWithParams(p.PrivateKey, &seed, "tag:0,implicit")
	if err != nil || len(innerRest) != 0 || len(seed) != mlkem1024SeedSize {
		return nil, fmt.Errorf("%w: PKCS#8 private key is not a %d-byte seed", ErrMLKEMKey, mlkem1024SeedSize)
	}
	dk, err := mlkem.NewDecapsulationKey1024(seed)
	if err != nil {
		return nil, errors.Join(ErrMLKEMKey, err)
	}
	return dk, nil
}

func mlkem1024PublicKeyPEM(raw []byte) string {
	// Marshalling a fixed struct of an OID and a bit string cannot fail.
	der, _ := asn1.Marshal(kemSPKI{
		Algorithm: kemAlgorithmIdentifier{Algorithm: OIDMLKEM1024},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8}, //nolint:mnd // bits per byte
	})
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// MLKEMPublicKey returns the PEM SPKI public key of an ML-KEM key.
func (s StandardCrypto) MLKEMPublicKey(kid string) (string, error) {
	k, ok := s.keysByID[kid]
	if !ok {
		return "", fmt.Errorf("no ml-kem key with id [%s]: %w", kid, ErrCertNotFound)
	}
	mk, ok := k.(StandardMLKEMCrypto)
	if !ok {
		return "", fmt.Errorf("key with id [%s] is not an ML-KEM key: %w", kid, ErrCertNotFound)
	}
	return mk.publicKeyPEM, nil
}
