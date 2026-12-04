package security

import (
	"context"
	"crypto/mlkem"
	"encoding/asn1"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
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

	// kmsCallTimeout bounds each KMS call, at startup and for a rewrap. It is well inside
	// the server's default write timeout.
	kmsCallTimeout = 5 * time.Second
	// kmsLoadRetryInterval spaces retries of a KMS key that failed to load.
	kmsLoadRetryInterval = 30 * time.Second
)

// OIDMLKEM1024 is the NIST-assigned OID for ML-KEM-1024
// (id-alg-ml-kem-1024, 2.16.840.1.101.3.4.4.3).
var OIDMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

var (
	ErrMLKEMEnvelope = errors.New("invalid mlkem-wrapped key")
	ErrMLKEMKey      = errors.New("invalid ML-KEM-1024 key")
	// ErrMLKEMUnavailable marks a failure of the key service (AWS KMS) rather
	// than of the request: throttling, access, credentials, network, timeout
	// or a KMS key that isn't ML-KEM-1024. Callers should report it as a
	// retryable server error, never as a tampered or malformed request.
	ErrMLKEMUnavailable = errors.New("ML-KEM key service unavailable")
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

// mlkemKeySource holds the private half of an ML-KEM-1024 key. The AWS KMS
// implementation never exposes the private key to this process.
type mlkemKeySource interface {
	// publicKeyPEM returns the key's PEM SPKI public key.
	publicKeyPEM(ctx context.Context) (string, error)
	// decapsulate recovers the ML-KEM shared secret for a KEM ciphertext.
	decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error)
}

// StandardMLKEMCrypto is an ML-KEM-1024 KAS key. Its private half lives either
// in AWS KMS (KMSKeyID set) or in a local PKCS#8 seed file (Private set).
type StandardMLKEMCrypto struct {
	KeyPairInfo
	source mlkemKeySource
}

// kmsAPI is the subset of the AWS KMS client this package uses.
type kmsAPI interface {
	GetPublicKey(ctx context.Context, params *kms.GetPublicKeyInput, optFns ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Decapsulate(ctx context.Context, params *kms.DecapsulateInput, optFns ...func(*kms.Options)) (*kms.DecapsulateOutput, error)
}

// kmsMLKEMKey is an ML-KEM-1024 key held in AWS KMS. It is loaded lazily: a
// KMS problem at startup leaves this key unavailable (rewraps get a retryable
// error) without stopping the other keys from loading. Until a load succeeds,
// it is retried at most once every kmsLoadRetryInterval.
type kmsMLKEMKey struct {
	kid        string
	configured string // kms_key_id from config: key ID, ARN or alias

	mu      sync.Mutex
	client  kmsAPI
	keyARN  string // the key ARN that GetPublicKey returned
	pubPEM  string
	lastErr error
	lastTry time.Time
	now     func() time.Time
}

func newKMSMLKEMKey(kid, configured string) *kmsMLKEMKey {
	return &kmsMLKEMKey{kid: kid, configured: configured, now: time.Now}
}

// load fetches and checks the KMS public key once. It holds the lock across
// the KMS call so that concurrent rewraps don't each call KMS.
func (k *kmsMLKEMKey) load(ctx context.Context) (string, kmsAPI, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.pubPEM != "" {
		return k.keyARN, k.client, nil
	}
	if k.lastErr != nil && k.now().Sub(k.lastTry) < kmsLoadRetryInterval {
		return "", nil, k.lastErr
	}
	k.lastTry = k.now()
	k.lastErr = k.fetch(ctx)
	if k.lastErr != nil {
		return "", nil, k.lastErr
	}
	return k.keyARN, k.client, nil
}

func (k *kmsMLKEMKey) fetch(ctx context.Context) error {
	// The result is cached for every caller, so it must not depend on this
	// caller's cancellation or deadline: a client that gives up early would
	// otherwise leave its context error as lastErr and block the key for the
	// whole retry interval.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), kmsCallTimeout)
	defer cancel()
	if k.client == nil {
		client, err := newKMSClient(ctx, k.configured)
		if err != nil {
			return fmt.Errorf("%w: key [%s]: %w", ErrMLKEMUnavailable, k.kid, err)
		}
		k.client = client
	}
	out, err := k.client.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(k.configured)})
	if err != nil {
		return fmt.Errorf("%w: key [%s]: kms get public key failed: %w", ErrMLKEMUnavailable, k.kid, err)
	}
	if out.KeySpec != kmstypes.KeySpecMlKem1024 {
		return fmt.Errorf("%w: key [%s]: kms key spec is %q, want %q: %w", ErrMLKEMUnavailable, k.kid, out.KeySpec, kmstypes.KeySpecMlKem1024, ErrMLKEMKey)
	}
	if out.KeyUsage != kmstypes.KeyUsageTypeEncapsulateDecapsulate {
		return fmt.Errorf("%w: key [%s]: kms key usage is %q, want %q: %w", ErrMLKEMUnavailable, k.kid, out.KeyUsage, kmstypes.KeyUsageTypeEncapsulateDecapsulate, ErrMLKEMKey)
	}
	raw, err := parseMLKEM1024SPKI(out.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: key [%s]: %w", ErrMLKEMUnavailable, k.kid, err)
	}
	// Decapsulate by the key ARN, not an alias, so that moving the alias
	// can't split the cached public key from the key that decapsulates.
	k.keyARN = aws.ToString(out.KeyId)
	if k.keyARN == "" {
		k.keyARN = k.configured
	}
	k.pubPEM = mlkem1024PublicKeyPEM(raw)
	return nil
}

func (k *kmsMLKEMKey) publicKeyPEM(ctx context.Context) (string, error) {
	if _, _, err := k.load(ctx); err != nil {
		return "", err
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	return k.pubPEM, nil
}

func (k *kmsMLKEMKey) decapsulate(ctx context.Context, ciphertext []byte) ([]byte, error) {
	keyARN, client, err := k.load(ctx)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, kmsCallTimeout)
	defer cancel()
	out, err := client.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId:                      aws.String(keyARN),
		EncapsulationAlgorithm:     kmstypes.EncapsulationAlgorithmSpecMlKem,
		SharedSecretCiphertextBlob: ciphertext,
	})
	if err != nil {
		// The ciphertext length is checked before this call and ML-KEM
		// decapsulation accepts any ciphertext of that length, so a KMS
		// error here is a service, access or network problem, not tamper.
		return nil, fmt.Errorf("%w: key [%s]: kms decapsulate failed: %w", ErrMLKEMUnavailable, k.kid, err)
	}
	return out.SharedSecret, nil
}

type localMLKEMKey struct {
	pubPEM string
	dk     *mlkem.DecapsulationKey1024
}

func (k localMLKEMKey) publicKeyPEM(context.Context) (string, error) {
	return k.pubPEM, nil
}

func (k localMLKEMKey) decapsulate(_ context.Context, ciphertext []byte) ([]byte, error) {
	ss, err := k.dk.Decapsulate(ciphertext)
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

// loadMLKEMKey loads an ML-KEM key. A configuration mistake (neither or both
// of kms_key_id and private, or a bad local key file) is an error. A KMS
// problem is not: it is logged, and the key stays unavailable until KMS
// answers, so the RSA and EC keys still load.
func loadMLKEMKey(k KeyPairInfo) (StandardMLKEMCrypto, error) {
	switch {
	case k.KMSKeyID != "" && k.Private != "":
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: set only one of kms_key_id and private", k.KID)
	case k.KMSKeyID != "":
		key := newKMSMLKEMKey(k.KID, k.KMSKeyID)
		if _, err := key.publicKeyPEM(context.Background()); err != nil {
			slog.Warn("ML-KEM KMS key not available yet; rewraps with it will fail until KMS answers",
				slog.String("kid", k.KID),
				slog.Any("error", err),
			)
		}
		return StandardMLKEMCrypto{KeyPairInfo: k, source: key}, nil
	case k.Private != "":
		return loadLocalMLKEMKey(k)
	default:
		return StandardMLKEMCrypto{}, fmt.Errorf("key [%s]: ML-KEM key needs kms_key_id or private", k.KID)
	}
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
		KeyPairInfo: k,
		source:      localMLKEMKey{pubPEM: mlkem1024PublicKeyPEM(dk.EncapsulationKey().Bytes()), dk: dk},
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
	ss, err := k.source.decapsulate(ctx, env.KEMCiphertext)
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

// HasMLKEMKey reports whether kid names an ML-KEM key, without calling KMS.
func (s StandardCrypto) HasMLKEMKey(kid string) bool {
	_, ok := s.keysByID[kid].(StandardMLKEMCrypto)
	return ok
}

// MLKEMPublicKey returns the PEM SPKI public key of an ML-KEM key.
func (s StandardCrypto) MLKEMPublicKey(ctx context.Context, kid string) (string, error) {
	k, ok := s.keysByID[kid]
	if !ok {
		return "", fmt.Errorf("no ml-kem key with id [%s]: %w", kid, ErrCertNotFound)
	}
	mk, ok := k.(StandardMLKEMCrypto)
	if !ok {
		return "", fmt.Errorf("key with id [%s] is not an ML-KEM key: %w", kid, ErrCertNotFound)
	}
	return mk.source.publicKeyPEM(ctx)
}
