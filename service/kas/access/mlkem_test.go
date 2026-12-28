package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

var testOIDMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

// writeMLKEMKeyFile writes a new ML-KEM-1024 key as a PKCS#8 seed PEM file.
func writeMLKEMKeyFile(t *testing.T) (string, *mlkem.DecapsulationKey1024) {
	t.Helper()
	dk, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	inner, err := asn1.MarshalWithParams(dk.Bytes(), "tag:0,implicit")
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		Version    int
		Algorithm  struct{ Algorithm asn1.ObjectIdentifier }
		PrivateKey []byte
	}{
		Algorithm:  struct{ Algorithm asn1.ObjectIdentifier }{testOIDMLKEM1024},
		PrivateKey: inner,
	})
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "mlkem.pem")
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600))
	return path, dk
}

// unavailableKeyManager stands in for an ML-KEM key whose KMS is down.
type unavailableKeyManager struct {
	trust.KeyManager
}

func (unavailableKeyManager) Decrypt(context.Context, trust.KeyDetails, []byte, []byte) (ocrypto.ProtectedKey, error) {
	return nil, fmt.Errorf("%w: kms decapsulate failed: ThrottlingException", security.ErrMLKEMUnavailable)
}

// newMLKEMProvider builds a KAS provider over the in-process key service with
// one local ML-KEM-1024 key, "mlkem1".
func newMLKEMProvider(t *testing.T, enabled bool) (*Provider, *mlkem.DecapsulationKey1024) {
	return newMLKEMProviderWith(t, enabled, nil)
}

func newMLKEMProviderWith(t *testing.T, enabled bool, wrap func(trust.KeyManager) trust.KeyManager) (*Provider, *mlkem.DecapsulationKey1024) {
	t.Helper()
	path, dk := writeMLKEMKeyFile(t)

	sc, err := security.NewStandardCrypto(security.StandardConfig{Keys: []security.KeyPairInfo{{
		Algorithm: security.AlgorithmMLKEM1024,
		KID:       "mlkem1",
		Private:   path,
	}}})
	require.NoError(t, err)

	inProcess := security.NewSecurityProviderAdapter(sc, []string{"mlkem1"}, nil)
	var manager trust.KeyManager = inProcess
	if wrap != nil {
		manager = wrap(inProcess)
	}
	delegator := trust.NewDelegatingKeyService(inProcess, logger.CreateTestLogger(), nil)
	delegator.RegisterKeyManagerCtx(inProcess.Name(), func(_ context.Context, _ *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
		return manager, nil
	})
	delegator.SetDefaultMode(inProcess.Name(), "", nil)

	cfg := KASConfig{Keyring: []CurrentKeyFor{{Algorithm: security.AlgorithmMLKEM1024, KID: "mlkem1"}}}
	cfg.Preview.MLKEMTDFEnabled = enabled
	return &Provider{
		KeyDelegator: delegator,
		KASConfig:    cfg,
		Logger:       logger.CreateTestLogger(),
		SDK:          &otdf.SDK{AuthorizationV2: &permittingAuthz{}},
		Tracer:       noop.NewTracerProvider().Tracer(""),
	}, dk
}

func mlkemWrap(t *testing.T, ek *mlkem.EncapsulationKey1024, dek []byte) []byte {
	t.Helper()
	ss, ct := ek.Encapsulate()
	gcm, err := ocrypto.NewAESGcm(ss)
	require.NoError(t, err)
	encDEK, err := gcm.Encrypt(dek)
	require.NoError(t, err)
	der, err := asn1.Marshal(struct {
		KEMCiphertext []byte `asn1:"tag:0"`
		EncryptedDEK  []byte `asn1:"tag:1"`
	}{ct, encDEK})
	require.NoError(t, err)
	return der
}

func mlkemRewrapRequest(t *testing.T, ek *mlkem.EncapsulationKey1024, kid string) *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	t.Helper()
	return mlkemRewrapRequestWith(t, attrPolicy(), ek, kid)
}

// mlkemRewrapRequestWith is mlkemRewrapRequest for the given policy.
func mlkemRewrapRequestWith(t *testing.T, pol *Policy, ek *mlkem.EncapsulationKey1024, kid string) *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	t.Helper()
	policyJSON, err := json.Marshal(pol)
	require.NoError(t, err)
	policyB64 := base64.StdEncoding.EncodeToString(policyJSON)

	dek := []byte("0123456789abcdef0123456789abcdef")
	mac := hmac.New(sha256.New, dek)
	mac.Write([]byte(policyB64))

	return &kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		Policy: &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "policy", Body: policyB64},
		KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{{
			KeyAccessObjectId: "kao",
			KeyAccessObject: &kaspb.KeyAccess{
				KeyType:       "mlkem-wrapped",
				Kid:           kid,
				WrappedKey:    mlkemWrap(t, ek, dek),
				PolicyBinding: &kaspb.PolicyBinding{Hash: base64.StdEncoding.EncodeToString(mac.Sum(nil))},
			},
		}},
	}
}

func TestVerifyRewrapRequestsMLKEM(t *testing.T) {
	t.Run("enabled", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, true)
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1"))
		require.NoError(t, err)
		require.NoError(t, results["kao"].Error)
		require.NotNil(t, results["kao"].DEK)
	})

	t.Run("disabled", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, false)
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1"))
		require.Error(t, err)
		require.ErrorContains(t, results["kao"].Error, "mlkem-wrapped not enabled")
	})

	t.Run("missing kid", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, true)
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), ""))
		require.Error(t, err)
		require.ErrorContains(t, results["kao"].Error, "kid required")
	})

	t.Run("wrong key", func(t *testing.T) {
		p, _ := newMLKEMProvider(t, true)
		other, err := mlkem.GenerateKey1024()
		require.NoError(t, err)
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, other.EncapsulationKey(), "mlkem1"))
		require.Error(t, err)
		require.Error(t, results["kao"].Error)
	})

	t.Run("mlkem-wrapped with a key that is not ML-KEM", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, true)
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), "unknown"))
		require.Error(t, err)
		require.ErrorContains(t, results["kao"].Error, "key type mismatch")
	})

	t.Run("KMS unavailable is retryable, not tamper", func(t *testing.T) {
		p, dk := newMLKEMProviderWith(t, true, func(m trust.KeyManager) trust.KeyManager { return unavailableKeyManager{m} })
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1"))
		require.Error(t, err)
		kaoErr := results["kao"].Error
		require.Error(t, kaoErr)
		assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(kaoErr))
		assert.NotContains(t, kaoErr.Error(), "bad request")
	})

	t.Run("key management on", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, true)
		p.Preview.KeyManagement = true
		_, results, err := p.verifyRewrapRequests(t.Context(), mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1"))
		require.Error(t, err)
		require.ErrorContains(t, results["kao"].Error, "not supported with key management")
	})

	// A "wrapped" or "ec-wrapped" KAO that names the ML-KEM key must not reach
	// it, with the preview flag off or on.
	for _, enabled := range []bool{false, true} {
		t.Run(fmt.Sprintf("wrapped with ML-KEM kid, enabled=%v", enabled), func(t *testing.T) {
			p, dk := newMLKEMProvider(t, enabled)
			req := mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1")
			req.KeyAccessObjects[0].KeyAccessObject.KeyType = "wrapped"
			_, results, err := p.verifyRewrapRequests(t.Context(), req)
			require.Error(t, err)
			require.ErrorContains(t, results["kao"].Error, "key type mismatch")
		})

		t.Run(fmt.Sprintf("ec-wrapped with ML-KEM kid, enabled=%v", enabled), func(t *testing.T) {
			p, dk := newMLKEMProvider(t, enabled)
			p.Preview.ECTDFEnabled = true
			eph, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			require.NoError(t, err)
			pkix, err := x509.MarshalPKIXPublicKey(&eph.PublicKey)
			require.NoError(t, err)
			req := mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1")
			req.KeyAccessObjects[0].KeyAccessObject.KeyType = "ec-wrapped"
			req.KeyAccessObjects[0].KeyAccessObject.EphemeralPublicKey = string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pkix}))
			_, results, err := p.verifyRewrapRequests(t.Context(), req)
			require.Error(t, err)
			require.ErrorContains(t, results["kao"].Error, "key type mismatch")
		})
	}
}

func TestPublicKeyMLKEM(t *testing.T) {
	req := &connect.Request[kaspb.PublicKeyRequest]{Msg: &kaspb.PublicKeyRequest{Algorithm: security.AlgorithmMLKEM1024}}

	t.Run("enabled", func(t *testing.T) {
		p, _ := newMLKEMProvider(t, true)
		res, err := p.PublicKey(t.Context(), req)
		require.NoError(t, err)
		assert.Equal(t, "mlkem1", res.Msg.GetKid())
		block, _ := pem.Decode([]byte(res.Msg.GetPublicKey()))
		require.NotNil(t, block)
		assert.Equal(t, "PUBLIC KEY", block.Type)
	})

	t.Run("legacy endpoint refuses ML-KEM", func(t *testing.T) {
		// It returns no kid, and a kid-less mlkem-wrapped KAO can't be rewrapped.
		p, _ := newMLKEMProvider(t, true)
		_, err := p.LegacyPublicKey(t.Context(), &connect.Request[kaspb.LegacyPublicKeyRequest]{
			Msg: &kaspb.LegacyPublicKeyRequest{Algorithm: security.AlgorithmMLKEM1024},
		})
		require.Error(t, err)
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	})

	t.Run("v=1 still returns the ML-KEM kid", func(t *testing.T) {
		p, _ := newMLKEMProvider(t, true)
		res, err := p.PublicKey(t.Context(), &connect.Request[kaspb.PublicKeyRequest]{
			Msg: &kaspb.PublicKeyRequest{Algorithm: security.AlgorithmMLKEM1024, V: "1"},
		})
		require.NoError(t, err)
		assert.Equal(t, "mlkem1", res.Msg.GetKid())
	})

	t.Run("disabled", func(t *testing.T) {
		p, _ := newMLKEMProvider(t, false)
		_, err := p.PublicKey(t.Context(), req)
		require.Error(t, err)
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	})
}

func TestTDF3RewrapCapsMLKEMKAOs(t *testing.T) {
	withKAOs := func(req *kaspb.UnsignedRewrapRequest_WithPolicyRequest, n int) *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
		kao := req.GetKeyAccessObjects()[0]
		out := &kaspb.UnsignedRewrapRequest_WithPolicyRequest{Policy: req.GetPolicy()}
		for i := range n {
			out.KeyAccessObjects = append(out.KeyAccessObjects, &kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
				KeyAccessObjectId: fmt.Sprintf("kao%d", i),
				KeyAccessObject:   kao.GetKeyAccessObject(),
			})
		}
		return out
	}

	for _, tc := range []struct {
		name       string
		configured int
		want       int
	}{
		{"default", 0, DefaultMaxMLKEMKAOsPerRequest},
		{"configured", 3, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, dk := newMLKEMProvider(t, true)
			p.MaxMLKEMKAOsPerRequest = tc.configured
			assert.Equal(t, tc.want, p.maxMLKEMKAOs())
			req := mlkemRewrapRequest(t, dk.EncapsulationKey(), "mlkem1")

			_, _, err := p.tdf3Rewrap(t.Context(), []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{withKAOs(req, tc.want+1)}, "", nil, &AdditionalRewrapContext{})
			require.ErrorContains(t, err, "too many mlkem-wrapped")
			assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))

			// The count is summed across policies.
			half := tc.want/2 + 1
			_, _, err = p.tdf3Rewrap(t.Context(), []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{withKAOs(req, half), withKAOs(req, half)}, "", nil, &AdditionalRewrapContext{})
			require.ErrorContains(t, err, "too many mlkem-wrapped")

			assert.Equal(t, tc.want, countMLKEMKAOs([]*kaspb.UnsignedRewrapRequest_WithPolicyRequest{withKAOs(req, tc.want)}))
		})
	}
}

func TestUpgradeMapToKeyringMLKEM(t *testing.T) {
	load := func(t *testing.T, kids ...string) *security.StandardCrypto {
		t.Helper()
		var keys []security.KeyPairInfo
		for _, kid := range kids {
			path, _ := writeMLKEMKeyFile(t)
			keys = append(keys, security.KeyPairInfo{Algorithm: security.AlgorithmMLKEM1024, KID: kid, Private: path})
		}
		sc, err := security.NewStandardCrypto(security.StandardConfig{Keys: keys})
		require.NoError(t, err)
		return sc
	}

	t.Run("one key is current", func(t *testing.T) {
		var cfg KASConfig
		cfg.UpgradeMapToKeyring(load(t, "m1"))
		assert.Equal(t, []CurrentKeyFor{{Algorithm: security.AlgorithmMLKEM1024, KID: "m1"}}, cfg.Keyring)
	})

	t.Run("several keys need the keyring", func(t *testing.T) {
		var cfg KASConfig
		cfg.UpgradeMapToKeyring(load(t, "m1", "m2"))
		assert.Empty(t, cfg.Keyring)
	})
}
