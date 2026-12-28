package access

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"golang.org/x/oauth2"
)

// These tests run the Go SDK against this KAS in process: the SDK encrypts a
// TDF to the KAS, then decrypts it through the KAS's real Rewrap handler.
// They keep SDK output and KAS policy decoding (decodePolicy, the strict JSON
// check, the policy binding) in step, which tests on hand-written policies
// cannot.

const roundTripAttr = "https://example.com/attr/A/value/1"

// roundTripProvider is takedownKAS serving an RSA-2048 key generated for the
// test, not the package's fixture key. It returns the public key (PEM) the
// SDK wraps to.
func roundTripProvider(t *testing.T) (*Provider, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	public, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)
	privatePEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	publicPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public})

	p, _, _ := releasingProviderWithKey(t, string(privatePEM), string(publicPEM))
	p.SDK = &otdf.SDK{AuthorizationV2: &permittingAuthz{}}
	p.Tracer = noop.NewTracerProvider().Tracer("")
	return p, string(publicPEM)
}

// dpopAuthInterceptor stands in for the platform's authentication: it takes
// the DPoP proof's public key, checks the proof is signed by it, and puts it
// in the context with a bearer for user-1, so Rewrap verifies the signed
// request token against the caller's DPoP key. Only the proof's signature is
// checked: not the access token, nor the proof's other headers and claims
// (typ, alg allowlist, iat, jti, htm, htu, ath).
func dpopAuthInterceptor(t *testing.T) connect.UnaryInterceptorFunc {
	t.Helper()
	bearer := jwt.New()
	require.NoError(t, bearer.Set(jwt.SubjectKey, "user-1"))
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			proof := req.Header().Get("DPoP")
			msg, err := jws.Parse([]byte(proof))
			if err != nil || len(msg.Signatures()) != 1 {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("no DPoP proof"))
			}
			hdr := msg.Signatures()[0].ProtectedHeaders()
			key := hdr.JWK()
			if key == nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("no DPoP key"))
			}
			if _, err := jws.Verify([]byte(proof), jws.WithKey(hdr.Algorithm(), key)); err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, err)
			}
			return next(ctxAuth.ContextWithAuthNInfo(ctx, key, bearer, "raw-bearer"), req)
		}
	}
}

// roundTripKAS serves p's Rewrap on an httptest server and returns an SDK
// client for it.
func roundTripKAS(t *testing.T, p *Provider) (*otdf.SDK, string) {
	t.Helper()
	mux := http.NewServeMux()
	path, handler := kasconnect.NewAccessServiceHandler(p, connect.WithInterceptors(
		dpopAuthInterceptor(t),
		audit.ContextServerInterceptor(p.Logger.Logger),
	))
	mux.Handle(path, handler)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	client, err := otdf.New(srv.URL,
		otdf.WithPlatformConfiguration(otdf.PlatformConfiguration{}),
		otdf.WithOAuthAccessTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: "at", TokenType: "DPoP"})),
		otdf.WithInsecurePlaintextConn(),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })
	return client, srv.URL
}

// encryptTo writes plaintext as a TDF to the KAS at kasURL, whose public key
// is kasPublic, with one data attribute.
func encryptTo(t *testing.T, client *otdf.SDK, kasURL, kasPublic string, plaintext []byte) []byte {
	t.Helper()
	return encryptWith(t, client, kasURL, kasPublic, plaintext, roundTripAttr)
}

// encryptWith is encryptTo with the given data attributes.
func encryptWith(t *testing.T, client *otdf.SDK, kasURL, kasPublic string, plaintext []byte, attributes ...string) []byte {
	t.Helper()
	var tdf bytes.Buffer
	_, err := client.CreateTDF(&tdf, bytes.NewReader(plaintext),
		otdf.WithAutoconfigure(false),
		otdf.WithKasInformation(otdf.KASInfo{URL: kasURL, PublicKey: kasPublic, KID: kasTestKID, Algorithm: "rsa:2048"}),
		otdf.WithDataAttributes(attributes...),
	)
	require.NoError(t, err)
	return tdf.Bytes()
}

// decrypt reads tdf through the KAS and returns the plaintext.
func decrypt(t *testing.T, client *otdf.SDK, kasURL string, tdf []byte) ([]byte, error) {
	t.Helper()
	r, err := client.LoadTDF(bytes.NewReader(tdf), otdf.WithKasAllowlist([]string{kasURL}))
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if _, err := r.WriteTo(&out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func TestSDKRoundTrip_DataAttributePolicy(t *testing.T) {
	p, kasPublic := roundTripProvider(t)
	client, kasURL := roundTripKAS(t, p)
	plaintext := []byte("sdk to kas and back")

	tdf := encryptTo(t, client, kasURL, kasPublic, plaintext)
	got, err := decrypt(t, client, kasURL, tdf)
	require.NoError(t, err)
	require.Equal(t, plaintext, got)

	// The SDK's policy reached the authorization decision with its attribute.
	authz, ok := p.SDK.AuthorizationV2.(*permittingAuthz)
	require.True(t, ok)
	require.Contains(t, authz.askedFQNs(), []string{roundTripAttr})
}

// TestSDKRoundTrip_TakenDownPolicyRefused decrypts an SDK-written TDF whose
// policy was taken down after it was written: the KAS reads the policy, finds
// its uuid taken down and refuses the key as content removed (not as a policy
// it cannot read).
func TestSDKRoundTrip_TakenDownPolicyRefused(t *testing.T) {
	p, kasPublic := roundTripProvider(t)
	client, kasURL := roundTripKAS(t, p)
	tdf := encryptTo(t, client, kasURL, kasPublic, []byte("taken down"))

	r, err := client.LoadTDF(bytes.NewReader(tdf), otdf.WithKasAllowlist([]string{kasURL}))
	require.NoError(t, err)
	pol, err := r.Policy()
	require.NoError(t, err)
	withLoadedTakedowns(t, p, pol.UUID)

	_, err = decrypt(t, client, kasURL, tdf)
	require.ErrorIs(t, err, otdf.ErrRewrapForbidden)
	require.ErrorContains(t, err, errWordContentRemoved)
}

// An SDK-written TDF with no data attributes opens unless they are required.
func TestSDKRoundTrip_NoDataAttributes(t *testing.T) {
	p, kasPublic := roundTripProvider(t)
	client, kasURL := roundTripKAS(t, p)
	tdf := encryptWith(t, client, kasURL, kasPublic, []byte("no attributes"))

	plain, err := decrypt(t, client, kasURL, tdf)
	require.NoError(t, err)
	require.Equal(t, "no attributes", string(plain))

	p.RequireDataAttributes = true
	_, err = decrypt(t, client, kasURL, tdf)
	require.ErrorIs(t, err, otdf.ErrRewrapForbidden)
	require.ErrorContains(t, err, errWordNoDataAttributes)

	// One attribute is enough to be decided on, and released.
	one := encryptWith(t, client, kasURL, kasPublic, []byte("one attribute"), roundTripAttr)
	plain, err = decrypt(t, client, kasURL, one)
	require.NoError(t, err)
	require.Equal(t, "one attribute", string(plain))
}
