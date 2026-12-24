package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

// --- helpers ----------------------------------------------------------------

// newP256 returns a fresh ECDSA P-256 keypair plus the RFC 7638-style
// thumbprint we use as a kid throughout the tests.
func newP256(t *testing.T) (*ecdsa.PrivateKey, []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	kid := append([]byte("kid-"), byteSlicePad(priv.X.Bytes(), 4)...)
	return priv, kid
}

func byteSlicePad(b []byte, n int) []byte {
	if len(b) >= n {
		return b[:n]
	}
	out := make([]byte, n)
	copy(out[n-len(b):], b)
	return out
}

// coseKeySetFromPub serializes a P-256 public key as a one-entry COSE Key
// Set CBOR (matching what authnz-rs publishes at /.well-known/cose-keys).
func coseKeySetFromPub(t *testing.T, pub *ecdsa.PublicKey, kid []byte) []byte {
	t.Helper()
	x := byteSlicePad(pub.X.Bytes(), 32)
	y := byteSlicePad(pub.Y.Bytes(), 32)
	key := map[int64]any{
		1:  int64(2),  // kty = EC2
		3:  int64(-7), // alg = ES256
		-1: int64(1),  // crv = P-256
		-2: x,
		-3: y,
		2:  kid, // kid
	}
	buf, err := cbor.Marshal([]map[int64]any{key})
	require.NoError(t, err)
	return buf
}

// signCWT signs a CWT with claims and returns base64url(COSE_Sign1) — the
// same wire format the RAR endpoint will accept as a subject_token.
func signCWT(t *testing.T, priv *ecdsa.PrivateKey, kid []byte, claims map[int64]any, custom map[string]any) string {
	t.Helper()
	// Encode claims as CBOR.
	payload := map[any]any{}
	for k, v := range claims {
		payload[k] = v
	}
	for k, v := range custom {
		payload[k] = v
	}
	payloadCBOR, err := cbor.Marshal(payload)
	require.NoError(t, err)

	signer, err := cose.NewSigner(cose.AlgorithmES256, priv)
	require.NoError(t, err)
	msg := cose.Sign1Message{
		Headers: cose.Headers{
			Protected: cose.ProtectedHeader{
				cose.HeaderLabelAlgorithm: cose.AlgorithmES256,
				cose.HeaderLabelKeyID:     kid,
			},
		},
		Payload: payloadCBOR,
	}
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	raw, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// keySetServer wraps a tiny httptest.Server that serves a COSE Key Set,
// mimicking authnz-rs's /.well-known/cose-keys.
func keySetServer(t *testing.T, body []byte) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/cose-key-set+cbor")
		_, _ = w.Write(body)
	}))
}

// standardClaims builds a CWT claims map with CBOR integer labels
// (RFC 8392 §4) for the standard registered claims used in tests.
// `sub` is parameterized so callers can mint tokens for distinct subjects
// (e.g. TestActorToken in authn_test.go mints bearer and actor CWTs with
// different subjects).
func standardClaims(iss, aud, sub string, ttl time.Duration) map[int64]any {
	now := time.Now().Unix()
	return map[int64]any{
		1: iss,                        // iss
		2: sub,                        // sub
		3: aud,                        // aud
		4: now + int64(ttl.Seconds()), // exp
		6: now,                        // iat
	}
}

// --- tests ------------------------------------------------------------------

func TestCWTVerifier_HappyPath(t *testing.T) {
	priv, kid := newP256(t)
	keySet := coseKeySetFromPub(t, &priv.PublicKey, kid)
	srv := keySetServer(t, keySet)
	defer srv.Close()

	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		Algorithm:   "ES256",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)

	subjectToken := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour),
		map[string]any{
			"email":             "alice@example.com",
			"arkavo_roles":      []any{"user", "reader"},
			"arkavo_account_id": "acct-1234",
		},
	)
	tok, jwtStr, err := v.VerifyCWTSubjectToken(context.Background(), subjectToken)
	require.NoError(t, err)
	require.NotNil(t, tok)
	require.Equal(t, "user-1", tok.Subject())
	require.NotEmpty(t, jwtStr)
	// Synthetic JWT is alg=none → ends with the trailing dot.
	require.Equal(t, byte('.'), jwtStr[len(jwtStr)-1])
}

func TestCWTVerifier_RejectsWrongIssuer(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	tok := signCWT(
		t, priv, kid,
		standardClaims("https://imposter.example", "opentdf-platform", "user-1", time.Hour),
		nil,
	)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "iss mismatch")
}

func TestCWTVerifier_RejectsWrongAudience(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	tok := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "some-other-rs", "user-1", time.Hour),
		nil,
	)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "aud")
}

func TestCWTVerifier_RejectsExpired(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	tok := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", -time.Minute),
		nil,
	)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

func TestCWTVerifier_RejectsUnknownKid(t *testing.T) {
	priv1, kid1 := newP256(t)
	priv2, kid2 := newP256(t)
	// Server publishes priv1's public key.
	srv := keySetServer(t, coseKeySetFromPub(t, &priv1.PublicKey, kid1))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	// Sign with priv2 and kid2 — server doesn't know it.
	tok := signCWT(
		t, priv2, kid2,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour),
		nil,
	)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), tok)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "verify")
}

func TestCWTVerifier_RejectsMalformedBase64(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), "!!!not base64!!!")
	require.Error(t, err)
}

func TestCWTVerifier_RejectsMalformedCBOR(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	// Valid base64, decodes to non-COSE bytes.
	garbage := base64.RawURLEncoding.EncodeToString([]byte("not a cose_sign1"))
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), garbage)
	require.Error(t, err)
}

func TestCWTVerifier_CustomClaimsRoundTrip(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	subjectToken := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour),
		map[string]any{
			"arkavo_roles":        []any{"admin", "reader"},
			"arkavo_entitlements": []any{"tdf:create", "tdf:decrypt"},
			"arkavo_account_id":   "acct-9999",
			"idp":                 "webauthn",
			"email":               "bob@example.com",
		},
	)
	tok, _, err := v.VerifyCWTSubjectToken(context.Background(), subjectToken)
	require.NoError(t, err)

	roles, ok := tok.Get("arkavo_roles")
	require.True(t, ok)
	rolesSlice, ok := roles.([]any)
	require.True(t, ok)
	require.Len(t, rolesSlice, 2)
	assert.Equal(t, "admin", rolesSlice[0])

	idp, ok := tok.Get("idp")
	require.True(t, ok)
	assert.Equal(t, "webauthn", idp)
}

func TestCWTVerifier_VerifyCWTClaims_ReturnsClaimsMap(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	token := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour),
		map[string]any{
			"arkavo_entitlements": []any{"https://patreon.arkavo.com/attr/campaign/value/13167240"},
		},
	)
	m, err := v.VerifyCWTClaims(context.Background(), token)
	require.NoError(t, err)
	assert.Equal(t, "https://idp.example", m["iss"])
	assert.NotEmpty(t, m["sub"])
	ents, ok := m["arkavo_entitlements"].([]any)
	require.True(t, ok)
	assert.Equal(t, []any{"https://patreon.arkavo.com/attr/campaign/value/13167240"}, ents)
}

func TestCWTVerifier_VerifyCWTClaims_RejectsWrongAudience(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	token := signCWT(
		t, priv, kid,
		standardClaims("https://idp.example", "some-other-rs", "user-1", time.Hour),
		nil,
	)
	m, err := v.VerifyCWTClaims(context.Background(), token)
	require.Error(t, err)
	assert.Nil(t, m)
}

func TestCWTVerifier_VerifyCWTClaims_RejectsBadSignature(t *testing.T) {
	priv1, kid1 := newP256(t)
	priv2, _ := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv1.PublicKey, kid1))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	// Signed by a key outside the set, but claiming the published kid.
	token := signCWT(
		t, priv2, kid1,
		standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour),
		nil,
	)
	m, err := v.VerifyCWTClaims(context.Background(), token)
	require.Error(t, err)
	assert.Nil(t, m)
}

func TestCWTVerifier_AudienceArrayMatches(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)
	claims := standardClaims("https://idp.example", "", "user-1", time.Hour)
	claims[3] = []any{"some-other-rs", "opentdf-platform"} // aud as array
	tok := signCWT(t, priv, kid, claims, nil)
	_, _, err = v.VerifyCWTSubjectToken(context.Background(), tok)
	require.NoError(t, err)
}

func TestNewCWTVerifier_RejectsBadConfig(t *testing.T) {
	cases := map[string]CWTVerifierConfig{
		"missing url":   {Issuer: "i", Audience: "a"},
		"missing iss":   {COSEKeysURL: "https://x", Audience: "a"},
		"missing aud":   {COSEKeysURL: "https://x", Issuer: "i"},
		"bad algorithm": {COSEKeysURL: "https://x", Issuer: "i", Audience: "a", Algorithm: "RS256"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := NewCWTVerifier(context.Background(), c, nil)
			require.Error(t, err)
		})
	}
}

func TestDecodeCWTClaimsFromToken_ParseOnly(t *testing.T) {
	priv, kid := newP256(t)
	tokenRaw := signCWT(
		t, priv, kid,
		map[int64]any{
			1: "https://identity.arkavo.net",
			2: "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
			3: []any{"https://platform.arkavo.net"},
			4: int64(4102444800),
			6: int64(1700000000),
		},
		map[string]any{
			"arkavo_entitlements": []any{"https://arkavo.ai/attr/tdf/value/decrypt"},
			"arkavo_npe":          map[any]any{"type": "agent", "depth": uint64(0)},
		},
	)

	claims, err := DecodeCWTClaimsFromToken(tokenRaw)
	require.NoError(t, err)
	assert.Equal(t, "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK", claims["sub"])

	npe, _ := claims["arkavo_npe"].(map[string]any)
	assert.Equal(t, "agent", npe["type"])

	_, err = DecodeCWTClaimsFromToken("not-a-cwt")
	require.Error(t, err)
}

func TestDecodeClaimsFromToken_JOSEThenCWT(t *testing.T) {
	jose, err := encodeUnsignedJWT(map[string]any{"iss": "i", "sub": "s", "arkavo_patreon": map[string]any{"role": "consumer"}})
	require.NoError(t, err)
	m, err := DecodeClaimsFromToken(t.Context(), jose)
	require.NoError(t, err)
	assert.Equal(t, "i", m["iss"])
	assert.Equal(t, "s", m["sub"])
	pat, ok := m["arkavo_patreon"].(map[string]any)
	require.True(t, ok, "JOSE: arkavo_patreon should decode to a map")
	assert.Equal(t, "consumer", pat["role"])

	priv, kid := newP256(t)
	cwt := signCWT(
		t, priv, kid,
		map[int64]any{1: "i", 2: "s"},
		map[string]any{"arkavo_patreon": map[any]any{"role": "consumer"}},
	)
	m, err = DecodeClaimsFromToken(t.Context(), cwt)
	require.NoError(t, err)
	assert.Equal(t, "i", m["iss"])
	assert.Equal(t, "s", m["sub"])
	pat, ok = m["arkavo_patreon"].(map[string]any)
	require.True(t, ok, "CWT: arkavo_patreon should decode to a map")
	assert.Equal(t, "consumer", pat["role"])

	_, err = DecodeClaimsFromToken(t.Context(), "definitely-not-a-token")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "neither JWT nor CWT")
}

// A COSE content type marks a token minted for one verifier (the owner-KAS
// token, a game-server token). It is refused wherever the header sits, even
// when the signature, issuer and audience are all good.
func TestCWTVerifier_RejectsContentType(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()

	v, err := NewCWTVerifier(context.Background(), CWTVerifierConfig{
		COSEKeysURL: srv.URL,
		Issuer:      "https://idp.example",
		Audience:    "opentdf-platform",
		Algorithm:   "ES256",
		CacheTTL:    time.Minute,
	}, nil)
	require.NoError(t, err)

	payload := map[any]any{}
	for k, val := range standardClaims("https://idp.example", "opentdf-platform", "user-1", time.Hour) {
		payload[k] = val
	}
	payloadCBOR, err := cbor.Marshal(payload)
	require.NoError(t, err)
	signer, err := cose.NewSigner(cose.AlgorithmES256, priv)
	require.NoError(t, err)

	mint := func(protected cose.ProtectedHeader, unprotected cose.UnprotectedHeader) string {
		protected[cose.HeaderLabelAlgorithm] = cose.AlgorithmES256
		protected[cose.HeaderLabelKeyID] = kid
		msg := cose.Sign1Message{
			Headers: cose.Headers{Protected: protected, Unprotected: unprotected},
			Payload: payloadCBOR,
		}
		require.NoError(t, msg.Sign(rand.Reader, nil, signer))
		raw, err := msg.MarshalCBOR()
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}

	// Control: the same token with no content type verifies.
	_, err = v.VerifyCWTClaims(context.Background(), mint(cose.ProtectedHeader{}, nil))
	require.NoError(t, err)

	typed := map[string]string{
		"protected": mint(cose.ProtectedHeader{cose.HeaderLabelContentType: "application/owner-kas+cwt"}, nil),
		"unprotected": mint(cose.ProtectedHeader{},
			cose.UnprotectedHeader{cose.HeaderLabelContentType: "application/owner-kas+cwt"}),
	}
	for name, token := range typed {
		t.Run(name, func(t *testing.T) {
			_, err := v.VerifyCWTClaims(context.Background(), token)
			require.ErrorContains(t, err, "content type")
			_, err = v.VerifyAccessToken(context.Background(), token)
			require.ErrorContains(t, err, "content type")
		})
	}
}

var mldsaTestKid = bytes.Repeat([]byte{0x4d}, 32)

func newMLDSA87(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	priv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	return priv
}

func mldsaCOSEKey(pub *mldsa.PublicKey) map[int64]any {
	return map[int64]any{1: 7, 2: mldsaTestKid, 3: -50, -1: pub.Bytes()}
}

func es256COSEKey(t *testing.T, pub *ecdsa.PublicKey, kid []byte) map[int64]any {
	t.Helper()
	var set []map[int64]any
	require.NoError(t, cbor.Unmarshal(coseKeySetFromPub(t, pub, kid), &set))
	require.Len(t, set, 1)
	return set[0]
}

func encodeKeySet(t *testing.T, keys ...map[int64]any) []byte {
	t.Helper()
	b, err := cbor.Marshal(keys)
	require.NoError(t, err)
	return b
}

// signMLDSACWT signs the standard claims; edit changes the message before the
// signature, and opts is ML-DSA's context.
func signMLDSACWT(t *testing.T, priv *mldsa.PrivateKey, opts *mldsa.Options, edit func(*cose.Sign1Message)) string {
	t.Helper()
	payload, err := cbor.Marshal(standardClaims("i", "a", "s", time.Hour))
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Payload = payload
	msg.Headers.Protected[cose.HeaderLabelAlgorithm] = coseAlgorithmMLDSA87
	msg.Headers.Protected[cose.HeaderLabelKeyID] = mldsaTestKid
	if edit != nil {
		edit(msg)
	}
	require.NoError(t, msg.Sign(rand.Reader, nil, mldsaTestSigner{priv, msg, opts}))
	raw, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

type mldsaTestSigner struct {
	priv *mldsa.PrivateKey
	msg  *cose.Sign1Message
	opts *mldsa.Options
}

// Algorithm names whatever the header claims, so a test can sign a wrong one.
func (s mldsaTestSigner) Algorithm() cose.Algorithm {
	alg, _ := s.msg.Headers.Protected.Algorithm()
	return alg
}

func (s mldsaTestSigner) Sign(_ io.Reader, content []byte) ([]byte, error) {
	if s.opts == nil {
		return s.priv.Sign(nil, content, &mldsa.Options{})
	}
	return s.priv.Sign(nil, content, s.opts)
}

// signES256CWT is signMLDSACWT for ES256.
func signES256CWT(t *testing.T, priv *ecdsa.PrivateKey, kid []byte, edit func(*cose.Sign1Message)) string {
	t.Helper()
	payload, err := cbor.Marshal(standardClaims("i", "a", "s", time.Hour))
	require.NoError(t, err)
	msg := cose.NewSign1Message()
	msg.Payload = payload
	msg.Headers.Protected[cose.HeaderLabelAlgorithm] = cose.AlgorithmES256
	msg.Headers.Protected[cose.HeaderLabelKeyID] = kid
	if edit != nil {
		edit(msg)
	}
	signer, err := cose.NewSigner(cose.AlgorithmES256, priv)
	require.NoError(t, err)
	require.NoError(t, msg.Sign(rand.Reader, nil, signer))
	raw, err := msg.MarshalCBOR()
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func TestCWTVerifier_KeySelection(t *testing.T) {
	const (
		noKid       = "names no key in its protected header"
		unprotected = "unprotected header"
		noKey       = "no usable COSE key has the token's kid"
		badSig      = "signature does not verify"
	)
	es, es2 := []byte("es-kid"), []byte("es-kid-2")
	esPriv, _ := newP256(t)
	es2Priv, _ := newP256(t)
	pq, pq2 := newMLDSA87(t), newMLDSA87(t)
	pq2Kid := bytes.Repeat([]byte{0x4e}, 32)
	pq2Key := mldsaCOSEKey(pq2.PublicKey())
	pq2Key[2] = pq2Kid
	srv := keySetServer(t, encodeKeySet(t,
		es256COSEKey(t, &esPriv.PublicKey, es), es256COSEKey(t, &es2Priv.PublicKey, es2),
		mldsaCOSEKey(pq.PublicKey()), pq2Key))
	defer srv.Close()

	setKid := func(kid []byte) func(*cose.Sign1Message) {
		return func(m *cose.Sign1Message) { m.Headers.Protected[cose.HeaderLabelKeyID] = kid }
	}
	dropKid := func(m *cose.Sign1Message) { delete(m.Headers.Protected, cose.HeaderLabelKeyID) }
	moveKid := func(m *cose.Sign1Message) {
		m.Headers.Unprotected[cose.HeaderLabelKeyID] = m.Headers.Protected[cose.HeaderLabelKeyID]
		dropKid(m)
	}
	addUnprotected := func(m *cose.Sign1Message) { m.Headers.Unprotected[int64(99)] = int64(1) }
	esToken, pqToken := signES256CWT(t, esPriv, es, nil), signMLDSACWT(t, pq, nil, nil)

	for name, c := range map[string]struct {
		alg, token string
		refusal    string // empty: accepted
	}{
		"both: es256":                  {"", esToken, ""},
		"both: ml-dsa":                 {"", pqToken, ""},
		"es256 only: es256":            {algorithmES256, esToken, ""},
		"es256 only: ml-dsa":           {algorithmES256, pqToken, noKey},
		"ml-dsa only: ml-dsa":          {algorithmMLDSA87, pqToken, ""},
		"ml-dsa only: es256":           {algorithmMLDSA87, esToken, noKey},
		"es256: no kid":                {"", signES256CWT(t, esPriv, es, dropKid), noKid},
		"es256: empty kid":             {"", signES256CWT(t, esPriv, []byte{}, nil), noKid},
		"es256: kid only unprotected":  {"", signES256CWT(t, esPriv, es, moveKid), noKid},
		"es256: unprotected header":    {"", signES256CWT(t, esPriv, es, addUnprotected), unprotected},
		"es256: another key's kid":     {"", signES256CWT(t, esPriv, es2, nil), badSig},
		"es256: unlisted kid":          {"", signES256CWT(t, esPriv, []byte("other"), nil), noKey},
		"ml-dsa: no kid":               {"", signMLDSACWT(t, pq, nil, dropKid), noKid},
		"ml-dsa: kid only unprotected": {"", signMLDSACWT(t, pq, nil, moveKid), noKid},
		"ml-dsa: unprotected header":   {"", signMLDSACWT(t, pq, nil, addUnprotected), unprotected},
		"ml-dsa: another key's kid":    {"", signMLDSACWT(t, pq, nil, setKid(pq2Kid)), badSig},
		"ml-dsa: an es256 key's kid":   {"", signMLDSACWT(t, pq, nil, setKid(es)), badSig},
		"ml-dsa: an unlisted key":      {"", signMLDSACWT(t, newMLDSA87(t), nil, nil), badSig},
		"ml-dsa: a non-empty context":  {"", signMLDSACWT(t, pq, &mldsa.Options{Context: "x"}, nil), badSig},
		"ml-dsa: alg not the key's": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			m.Headers.Protected[cose.HeaderLabelAlgorithm] = cose.AlgorithmES256
		}), "algorithm mismatch"},
		"ml-dsa: a critical header": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			m.Headers.Protected[int64(99)] = int64(1)
			m.Headers.Protected[cose.HeaderLabelCritical] = []any{int64(99)}
		}), "critical headers"},
	} {
		t.Run(name, func(t *testing.T) {
			v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{
				COSEKeysURL: srv.URL, Issuer: "i", Audience: "a", Algorithm: c.alg,
			}, nil)
			require.NoError(t, err)
			claims, err := v.VerifyCWTClaims(t.Context(), c.token)
			if c.refusal != "" {
				require.ErrorContains(t, err, c.refusal)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "s", claims["sub"])
		})
	}
}

func TestCWTVerifier_TimeClaims(t *testing.T) {
	priv, kid := newP256(t)
	srv := keySetServer(t, coseKeySetFromPub(t, &priv.PublicKey, kid))
	defer srv.Close()
	v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{COSEKeysURL: srv.URL, Issuer: "i", Audience: "a"}, nil)
	require.NoError(t, err)

	const noExp, badNbf = "no numeric exp", "nbf is not numeric"
	now := time.Now().Unix()
	for name, c := range map[string]struct {
		label   int64
		value   any // nil: the claim is absent
		refusal string
	}{
		"exp absent":      {cwtLabelExp, nil, noExp},
		"exp text":        {cwtLabelExp, "4102444800", noExp},
		"exp bool":        {cwtLabelExp, true, noExp},
		"exp NaN":         {cwtLabelExp, math.NaN(), noExp},
		"exp infinite":    {cwtLabelExp, math.Inf(1), noExp},
		"exp past int64":  {cwtLabelExp, uint64(math.MaxUint64), noExp},
		"exp tagged time": {cwtLabelExp, cbor.Tag{Number: 1, Content: now + 60}, noExp},
		"exp passed":      {cwtLabelExp, now - 1, "expired"},
		"exp fractional":  {cwtLabelExp, float64(now) + 60.5, ""},
		"nbf absent":      {cwtLabelNbf, nil, ""},
		"nbf passed":      {cwtLabelNbf, now - 1, ""},
		"nbf ahead":       {cwtLabelNbf, now + 60, "not yet valid"},
		"nbf text":        {cwtLabelNbf, "0", badNbf},
		"nbf past int64":  {cwtLabelNbf, uint64(math.MaxUint64), badNbf},
	} {
		t.Run(name, func(t *testing.T) {
			claims := standardClaims("i", "a", "s", time.Hour)
			claims[c.label] = c.value
			if c.value == nil {
				delete(claims, c.label)
			}
			_, err := v.VerifyAccessToken(t.Context(), signCWT(t, priv, kid, claims, nil))
			if c.refusal != "" {
				require.ErrorContains(t, err, c.refusal)
				return
			}
			require.NoError(t, err)
		})
	}
}

// Keys and tokens made by another implementation.
func TestCWTVerifier_OpenSSLVectors(t *testing.T) {
	raw, err := os.ReadFile("testdata/openssl_cwt_vectors.json")
	require.NoError(t, err)
	var vec struct {
		Issuer     string            `json:"issuer"`
		Audience   string            `json:"audience"`
		Subject    string            `json:"subject"`
		COSEKeySet string            `json:"cose_key_set"`
		Tokens     map[string]string `json:"tokens"`
	}
	require.NoError(t, json.Unmarshal(raw, &vec))
	keySet, err := base64.RawURLEncoding.DecodeString(vec.COSEKeySet)
	require.NoError(t, err)
	srv := keySetServer(t, keySet)
	defer srv.Close()
	require.Len(t, vec.Tokens, 2)
	for alg, token := range vec.Tokens {
		t.Run(alg, func(t *testing.T) {
			v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{
				COSEKeysURL: srv.URL, Issuer: vec.Issuer, Audience: vec.Audience, Algorithm: alg,
			}, nil)
			require.NoError(t, err)
			claims, err := v.VerifyCWTClaims(t.Context(), token)
			require.NoError(t, err)
			assert.Equal(t, vec.Subject, claims["sub"])
		})
	}
}

func TestDecodeCOSEKeySet_SkipsUnusableEntries(t *testing.T) {
	pub := newMLDSA87(t).PublicKey()
	esPriv, _ := newP256(t)
	good := es256COSEKey(t, &esPriv.PublicKey, []byte("es"))
	akp := func(label int64, value any) map[int64]any {
		m := mldsaCOSEKey(pub)
		m[label] = value
		return m
	}
	ec2 := func(label int64, value any) map[int64]any {
		m := es256COSEKey(t, &esPriv.PublicKey, []byte("es"))
		m[label] = value
		return m
	}
	without := func(m map[int64]any, label int64) map[int64]any {
		delete(m, label)
		return m
	}
	for name, c := range map[string]struct {
		entry  any
		reason string
	}{
		"text":                 {"key", "not a map"},
		"an integer":           {7, "not a map"},
		"a text label":         {map[any]any{1: 2, "kid": "es"}, "not a map"},
		"another kty":          {akp(1, 1), "kty"},
		"ml-dsa: no alg":       {without(mldsaCOSEKey(pub), 3), "alg"},
		"ml-dsa: 65":           {akp(3, -49), "alg"},
		"ml-dsa: a float alg":  {akp(3, -50.9), "alg"},
		"ml-dsa: no kid":       {akp(2, []byte{}), "kid"},
		"ml-dsa: a short kid":  {akp(2, mldsaTestKid[1:]), "kid"},
		"ml-dsa: short pub":    {akp(-1, pub.Bytes()[1:]), "pub"},
		"ml-dsa: private key":  {akp(-2, make([]byte, mldsa.PrivateKeySize)), "members"},
		"es256: es384's alg":   {ec2(3, -35), "alg"},
		"es256: another curve": {ec2(-1, 2), "crv"},
		"es256: short x":       {ec2(-2, make([]byte, 31)), "coordinate"},
		"es256: long y":        {ec2(-3, make([]byte, 33)), "coordinate"},
		"es256: off the curve": {ec2(-2, make([]byte, 32)), "curve"},
		"es256: private key":   {ec2(-4, make([]byte, 32)), "private"},
		"es256: a float alg":   {ec2(3, -7.0), "alg"},
		"es256: no kid":        {without(ec2(3, -7), 2), "kid"},
	} {
		t.Run(name, func(t *testing.T) {
			alone, err := cbor.Marshal([]any{c.entry})
			require.NoError(t, err)
			_, _, err = decodeCOSEKeySet(alone)
			require.ErrorContains(t, err, "no usable")
			require.ErrorContains(t, err, c.reason)

			beside, err := cbor.Marshal([]any{c.entry, good})
			require.NoError(t, err)
			keys, skipped, err := decodeCOSEKeySet(beside)
			require.NoError(t, err)
			require.Len(t, keys, 1)
			assert.Equal(t, algorithmES256, keys[0].name)
			require.Len(t, skipped, 1)
			assert.Contains(t, skipped[0], c.reason)
		})
	}
}

// roundTripFunc stands in for the network, so synctest's clock runs.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func keySetResponse(status int, body []byte) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{}, Body: io.NopCloser(bytes.NewReader(body))}
}

func newFetchTestVerifier(t *testing.T, fetch roundTripFunc) *CWTVerifier {
	t.Helper()
	v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{
		COSEKeysURL: "https://idp.example/keys", Issuer: "i", Audience: "a",
		HTTPClient: &http.Client{Transport: fetch},
	}, nil)
	require.NoError(t, err)
	return v
}

func TestCWTVerifier_KeySetSizeLimit(t *testing.T) {
	priv, kid := newP256(t)
	good := es256COSEKey(t, &priv.PublicKey, kid)
	body := func(size int) []byte {
		// The padding entry's own length is encoded in three bytes.
		pad := size - len(encodeKeySet(t, good, map[int64]any{99: make([]byte, 300)})) + 300
		b := encodeKeySet(t, good, map[int64]any{99: make([]byte, pad)})
		require.Len(t, b, size)
		return b
	}
	const limit = 16384
	token := signES256CWT(t, priv, kid, nil)
	for size, refusal := range map[int]string{limit: "", limit + 1: "larger than"} {
		v := newFetchTestVerifier(t, func(*http.Request) (*http.Response, error) {
			return keySetResponse(http.StatusOK, body(size)), nil
		})
		_, err := v.VerifyCWTClaims(t.Context(), token)
		if refusal == "" {
			require.NoError(t, err)
		} else {
			require.ErrorContains(t, err, refusal)
		}
	}
}

func TestCWTVerifier_FetchTimesOut(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		newFetchTestVerifier(t, func(r *http.Request) (*http.Response, error) {
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(time.Hour):
				return nil, errors.New("never answered")
			}
		})
		assert.LessOrEqual(t, time.Since(start), 5*time.Second)
	})
}

func TestCWTVerifier_BacksOffAfterAFailedFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, kid := newP256(t)
		set := encodeKeySet(t, es256COSEKey(t, &priv.PublicKey, kid))
		token := signES256CWT(t, priv, kid, nil)
		status, fetches := http.StatusBadGateway, 0
		v := newFetchTestVerifier(t, func(*http.Request) (*http.Response, error) {
			fetches++
			return keySetResponse(status, set), nil
		})
		for range 10 {
			_, err := v.VerifyCWTClaims(t.Context(), token)
			require.ErrorContains(t, err, "502")
		}
		assert.Equal(t, 1, fetches)

		status = http.StatusOK
		time.Sleep(time.Second)
		_, err := v.VerifyCWTClaims(t.Context(), token)
		require.NoError(t, err)
		assert.Equal(t, 2, fetches)
	})
}

// A caller that gives up returns at once, and neither aborts the fetch others
// wait for nor counts as a failure of the IdP.
func TestCWTVerifier_CallerDeadlineDoesNotAbortTheFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, kid := newP256(t)
		set := encodeKeySet(t, es256COSEKey(t, &priv.PublicKey, kid))
		token := signES256CWT(t, priv, kid, nil)
		fetches := 0
		v := newFetchTestVerifier(t, func(r *http.Request) (*http.Response, error) {
			fetches++
			select {
			case <-r.Context().Done():
				return nil, r.Context().Err()
			case <-time.After(3 * time.Second):
				return keySetResponse(http.StatusOK, set), nil
			}
		})
		time.Sleep(defaultCWTCacheTTL)

		start := time.Now()
		ctx, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()
		_, err := v.VerifyCWTClaims(ctx, token)
		require.ErrorIs(t, err, context.DeadlineExceeded)
		assert.Equal(t, time.Second, time.Since(start))

		_, err = v.VerifyCWTClaims(t.Context(), token)
		require.NoError(t, err)
		assert.Equal(t, 2, fetches)
	})
}

// A key the IdP stops listing stops verifying once the cache ages out, and a
// failed refresh refuses rather than going on with the old set.
func TestCWTVerifier_DroppedKeyStopsVerifying(t *testing.T) {
	esPriv, _ := newP256(t)
	es := []byte("es-kid")
	pq := newMLDSA87(t)
	status, body := http.StatusOK, encodeKeySet(t, es256COSEKey(t, &esPriv.PublicKey, es), mldsaCOSEKey(pq.PublicKey()))
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{COSEKeysURL: srv.URL, Issuer: "i", Audience: "a"}, nil)
	require.NoError(t, err)
	expire := func() { v.cachedAt = time.Now().Add(-v.cfg.CacheTTL) }
	endBackoff := func() { v.failedAt = time.Now().Add(-keySetFetchBackoff) }
	esToken := signCWT(t, esPriv, es, standardClaims("i", "a", "s", time.Hour), nil)
	pqToken := signMLDSACWT(t, pq, nil, nil)
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.NoError(t, err)

	status = http.StatusBadGateway
	expire()
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.Error(t, err)

	status, body = http.StatusOK, encodeKeySet(t, mldsaCOSEKey(pq.PublicKey()))
	endBackoff()
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.Error(t, err)
	_, err = v.VerifyCWTClaims(t.Context(), pqToken)
	require.NoError(t, err)
}

// However many entries are unusable, what is said of them stays short: the
// error reaches callers.
func TestDecodeCOSEKeySet_BoundsWhatItReports(t *testing.T) {
	entries := make([]any, 5000)
	for i := range entries {
		entries[i] = 7
	}
	alone, err := cbor.Marshal(entries)
	require.NoError(t, err)
	_, _, err = decodeCOSEKeySet(alone)
	require.ErrorContains(t, err, "4992 more")
	assert.Less(t, len(err.Error()), 1024)

	priv, kid := newP256(t)
	beside, err := cbor.Marshal(slices.Concat(entries, []any{es256COSEKey(t, &priv.PublicKey, kid)}))
	require.NoError(t, err)
	keys, skipped, err := decodeCOSEKeySet(beside)
	require.NoError(t, err)
	assert.Len(t, keys, 1)
	assert.Len(t, skipped, 9)
}

// Callers that find the cache empty together share one fetch, and one that
// looked just before it finished uses its result.
func TestCWTVerifier_CallersShareAFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		priv, kid := newP256(t)
		set := encodeKeySet(t, es256COSEKey(t, &priv.PublicKey, kid))
		token := signES256CWT(t, priv, kid, nil)
		var fetches atomic.Int32
		v := newFetchTestVerifier(t, func(*http.Request) (*http.Response, error) {
			fetches.Add(1)
			time.Sleep(time.Second)
			return keySetResponse(http.StatusOK, set), nil
		})
		time.Sleep(defaultCWTCacheTTL)

		var wg sync.WaitGroup
		for range 100 {
			wg.Go(func() {
				_, err := v.VerifyCWTClaims(t.Context(), token)
				assert.NoError(t, err)
			})
		}
		wg.Wait()
		assert.EqualValues(t, 2, fetches.Load())

		_, err := v.refreshKeys(t.Context())
		require.NoError(t, err)
		assert.EqualValues(t, 2, fetches.Load())
	})
}

// actorHandler adds the context's audit actor to a line, as logger does.
type actorHandler struct{ slog.Handler }

func (h actorHandler) Handle(ctx context.Context, r slog.Record) error {
	r.AddAttrs(slog.String("actor", audit.GetAuditDataFromContext(ctx).ActorID))
	return h.Handler.Handle(ctx, r)
}

// The fetch runs on its own goroutine, where a panic would end the process. It
// is a failed fetch like any other: callers share it until the backoff ends.
func TestCWTVerifier_APanicInTheFetchIsAFailedFetch(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var fetches atomic.Int32
		v := newFetchTestVerifier(t, func(*http.Request) (*http.Response, error) {
			fetches.Add(1)
			var deep func(int)
			deep = func(n int) {
				if n == 0 {
					panic("boom " + strings.Repeat("x", 100_000))
				}
				deep(n - 1)
			}
			deep(40) // a stack longer than is logged
			return nil, errors.New("unreachable")
		})
		buf := &bytes.Buffer{}
		v.log = &logger.Logger{Logger: slog.New(actorHandler{slog.NewJSONHandler(buf, nil)})}
		priv, kid := newP256(t)
		token := signES256CWT(t, priv, kid, nil)
		verify := func() {
			_, err := v.VerifyCWTClaims(audit.ContextWithActorID(t.Context(), "user-1"), token)
			require.ErrorContains(t, err, "cannot fetch COSE Key Set")
			assert.NotContains(t, err.Error(), "boom", "the panic is logged where it happens, not by each caller")
		}

		verify() // within the backoff of the fetch at construction
		assert.EqualValues(t, 1, fetches.Load())
		assert.Empty(t, buf.String())

		time.Sleep(keySetFetchBackoff)
		verify()
		verify()
		assert.EqualValues(t, 2, fetches.Load())

		var line map[string]any
		require.NoError(t, json.Unmarshal(buf.Bytes(), &line), "want one line")
		assert.Equal(t, "ERROR", line["level"])
		assert.Contains(t, line["panic"], "boom")
		stack, _ := line["stack"].(string)
		assert.Contains(t, stack, "goroutine")
		assert.Less(t, len(stack), maxLoggedStackLen+8)
		assert.Less(t, buf.Len(), 16<<10)
		assert.NotContains(t, buf.String(), "user-1", "the fetch is shared, so its panic is no one caller's")
		assert.NotContains(t, buf.String(), token[:12])
	})
}

// A registered claim is the one under its integer label; a text claim of the
// same name doesn't replace it, whatever order the map is read in.
func TestDecodeCWTClaims_IntegerLabelWins(t *testing.T) {
	payload, err := cbor.Marshal(map[any]any{cwtLabelExp: 100, "exp": 4102444800, cwtLabelSub: "a", "sub": "b", "alone": "c"})
	require.NoError(t, err)
	for range 50 {
		claims, err := decodeCWTClaims(payload)
		require.NoError(t, err)
		assert.EqualValues(t, 100, claims["exp"])
		assert.Equal(t, "a", claims["sub"])
		assert.Equal(t, "c", claims["alone"])
	}
}
