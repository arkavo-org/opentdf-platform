package access

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/asn1"
	"encoding/pem"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
)

// mlkemClientKeyPEM is an ML-KEM-1024 session key as OpenTDFKit sends it:
// PEM SPKI under id-alg-ml-kem-1024 with no parameters.
func mlkemClientKeyPEM(t *testing.T, oid asn1.ObjectIdentifier, raw []byte) string {
	t.Helper()
	der, err := asn1.Marshal(struct {
		Algorithm struct{ Algorithm asn1.ObjectIdentifier }
		PublicKey asn1.BitString
	}{
		Algorithm: struct{ Algorithm asn1.ObjectIdentifier }{oid},
		PublicKey: asn1.BitString{Bytes: raw, BitLength: len(raw) * 8},
	})
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

// rewrapWithClientKey runs tdf3Rewrap for a verified bearer with clientKey as
// the session key.
func rewrapWithClientKey(t *testing.T, p *Provider, clientKey string, reqs ...*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (string, policyKAOResults) {
	t.Helper()
	bearer := jwt.New()
	require.NoError(t, bearer.Set(jwt.SubjectKey, "client"))
	ctx := ctxAuth.ContextWithAuthNInfo(t.Context(), nil, bearer, "raw-bearer")
	info, err := getEntityInfo(ctx, p.Logger)
	require.NoError(t, err)
	var sessionKey string
	var results policyKAOResults
	next := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		sessionKey, results, err = p.tdf3Rewrap(ctx, reqs, clientKey, info, &AdditionalRewrapContext{})
		return nil, err
	}
	_, callErr := audit.ContextServerInterceptor(p.Logger.Logger)(next)(ctx, connect.NewRequest(&kaspb.RewrapRequest{}))
	require.NoError(t, callErr)
	return sessionKey, results
}

func TestTDF3RewrapMLKEMSessionKey(t *testing.T) {
	client, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	clientPEM := mlkemClientKeyPEM(t, testOIDMLKEM1024, client.EncapsulationKey().Bytes())

	t.Run("mlkem-wrapped KAO comes back wrapped to the session key", func(t *testing.T) {
		p, kas := newMLKEMProvider(t, true)
		sessionKey, results := rewrapWithClientKey(t, p, clientPEM, mlkemRewrapRequest(t, kas.EncapsulationKey(), "mlkem1"))
		assert.Empty(t, sessionKey, "an ML-KEM session key has no session public key")
		res := results["policy"]["kao"]
		require.NoError(t, res.Error)
		assert.Nil(t, res.EphemeralPublicKey)

		// The exact envelope OpenTDFKit matches byte for byte: SEQUENCE (1,634)
		// { [0] 1,568-byte ciphertext, [1] 60-byte nonce ‖ DEK ‖ tag }.
		env := res.Encapped
		require.Len(t, env, 1638)
		assert.Equal(t, []byte{0x30, 0x82, 0x06, 0x62, 0x80, 0x82, 0x06, 0x20}, env[:8])
		assert.Equal(t, []byte{0x81, 0x3C}, env[8+1568:8+1568+2])

		ss, err := client.Decapsulate(env[8 : 8+1568])
		require.NoError(t, err)
		gcm, err := ocrypto.NewAESGcm(ss)
		require.NoError(t, err)
		dek, err := gcm.Decrypt(env[8+1568+2:])
		require.NoError(t, err)
		assert.Equal(t, []byte("0123456789abcdef0123456789abcdef"), dek)
	})

	t.Run("refused while ML-KEM is not enabled", func(t *testing.T) {
		p := dissemKAS(t, false) // an RSA KAS with Preview.MLKEMTDFEnabled off
		_, results := rewrapWithClientKey(t, p, clientPEM, dissemRequest(t, noAttrPolicy(), "policy", "kao"))
		res := results["policy"]["kao"]
		require.Error(t, res.Error)
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(res.Error))
		assert.Empty(t, res.Encapped)
	})

	t.Run("RSA KAO with an ML-KEM session key once enabled", func(t *testing.T) {
		p := dissemKAS(t, false)
		p.Preview.MLKEMTDFEnabled = true
		_, results := rewrapWithClientKey(t, p, clientPEM, dissemRequest(t, noAttrPolicy(), "policy", "kao"))
		res := results["policy"]["kao"]
		require.NoError(t, res.Error)
		var env struct {
			KEMCiphertext []byte `asn1:"tag:0"`
			EncryptedDEK  []byte `asn1:"tag:1"`
		}
		_, err := asn1.Unmarshal(res.Encapped, &env)
		require.NoError(t, err)
		ss, err := client.Decapsulate(env.KEMCiphertext)
		require.NoError(t, err)
		gcm, err := ocrypto.NewAESGcm(ss)
		require.NoError(t, err)
		dek, err := gcm.Decrypt(env.EncryptedDEK)
		require.NoError(t, err)
		assert.Equal(t, []byte(plainKey), dek)
	})

	t.Run("malformed ML-KEM-1024 key is refused", func(t *testing.T) {
		p, kas := newMLKEMProvider(t, true)
		bad := mlkemClientKeyPEM(t, testOIDMLKEM1024, client.EncapsulationKey().Bytes()[:100])
		_, results := rewrapWithClientKey(t, p, bad, mlkemRewrapRequest(t, kas.EncapsulationKey(), "mlkem1"))
		res := results["policy"]["kao"]
		require.Error(t, res.Error)
		assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(res.Error))
	})
}

func TestExtractSRTBodyMLKEMClientKey(t *testing.T) {
	client, err := mlkem.GenerateKey1024()
	require.NoError(t, err)
	signer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	srt := func(clientKey string) string {
		body, err := protojson.Marshal(&kaspb.UnsignedRewrapRequest{
			Requests:        makeRewrapRequests(t, fauxPolicyBytes(t), false),
			ClientPublicKey: clientKey,
		})
		require.NoError(t, err)
		tok := jwt.New()
		require.NoError(t, tok.Set("requestBody", string(body)))
		raw, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, signer))
		require.NoError(t, err)
		return string(raw)
	}
	extract := func(clientKey string) (*kaspb.UnsignedRewrapRequest, error) {
		ctx := ctxAuth.ContextWithAuthNInfo(t.Context(), publicJWK(t, &signer.PublicKey), mockJWT(t), "bearer")
		p := &Provider{Logger: logger.CreateTestLogger()}
		body, _, err := p.extractSRTBody(ctx, http.Header{}, &kaspb.RewrapRequest{SignedRequestToken: srt(clientKey)})
		return body, err
	}

	pemKey := mlkemClientKeyPEM(t, testOIDMLKEM1024, client.EncapsulationKey().Bytes())
	body, err := extract(pemKey)
	require.NoError(t, err)
	assert.Equal(t, pemKey, body.GetClientPublicKey())

	_, err = extract(mlkemClientKeyPEM(t, testOIDMLKEM1024, client.EncapsulationKey().Bytes()[:100]))
	require.ErrorContains(t, err, "clientPublicKey parse failure")

	// ML-KEM-768 is not accepted: CNSA 2.0 calls for ML-KEM-1024.
	mlkem768 := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 2}
	k768, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	_, err = extract(mlkemClientKeyPEM(t, mlkem768, k768.EncapsulationKey().Bytes()))
	require.Error(t, err)
}
