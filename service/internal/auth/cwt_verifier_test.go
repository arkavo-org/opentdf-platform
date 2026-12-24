package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/fxamacker/cbor/v2"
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

var mldsaTestKid = []byte("mldsa-kid")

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

func TestCWTVerifier_MLDSA87(t *testing.T) {
	es := []byte("es-kid")
	esPriv, _ := newP256(t)
	pq := newMLDSA87(t)
	srv := keySetServer(t, encodeKeySet(t, es256COSEKey(t, &esPriv.PublicKey, es), mldsaCOSEKey(pq.PublicKey())))
	verifier := func(alg string) *CWTVerifier {
		v, err := NewCWTVerifier(t.Context(), CWTVerifierConfig{
			COSEKeysURL: srv.URL, Issuer: "i", Audience: "a", Algorithm: alg,
		}, nil)
		require.NoError(t, err)
		return v
	}
	esToken := signCWT(t, esPriv, es, standardClaims("i", "a", "s", time.Hour), nil)
	pqToken := signMLDSACWT(t, pq, nil, nil)

	for name, c := range map[string]struct {
		alg, token string
		ok         bool
	}{
		"both: es256":         {"", esToken, true},
		"both: ml-dsa":        {"", pqToken, true},
		"es256 only: es256":   {algorithmES256, esToken, true},
		"es256 only: ml-dsa":  {algorithmES256, pqToken, false},
		"ml-dsa only: ml-dsa": {algorithmMLDSA87, pqToken, true},
		"ml-dsa only: es256":  {algorithmMLDSA87, esToken, false},
		"another ml-dsa key":  {"", signMLDSACWT(t, newMLDSA87(t), nil, nil), false},
		"a non-empty context": {"", signMLDSACWT(t, pq, &mldsa.Options{Context: "x"}, nil), false},
		"alg not the key's": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			m.Headers.Protected[cose.HeaderLabelAlgorithm] = cose.AlgorithmES256
		}), false},
		"an unprotected header": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			m.Headers.Unprotected[int64(99)] = int64(1)
		}), false},
		"no kid": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			delete(m.Headers.Protected, cose.HeaderLabelKeyID)
		}), false},
		"a critical header": {"", signMLDSACWT(t, pq, nil, func(m *cose.Sign1Message) {
			m.Headers.Protected[int64(99)] = int64(1)
			m.Headers.Protected[cose.HeaderLabelCritical] = []any{int64(99)}
		}), false},
	} {
		t.Run(name, func(t *testing.T) {
			claims, err := verifier(c.alg).VerifyCWTClaims(t.Context(), c.token)
			if !c.ok {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, "s", claims["sub"])
		})
	}
}

func TestDecodeCOSEKeySet_SkipsUnusableEntries(t *testing.T) {
	pub := newMLDSA87(t).PublicKey()
	esPriv, _ := newP256(t)
	good := es256COSEKey(t, &esPriv.PublicKey, []byte("es"))
	edited := func(label int64, value any) map[int64]any {
		m := mldsaCOSEKey(pub)
		m[label] = value
		return m
	}
	noAlg := mldsaCOSEKey(pub)
	delete(noAlg, 3)
	noKid := mldsaCOSEKey(pub)
	delete(noKid, 2)
	otherES := es256COSEKey(t, &esPriv.PublicKey, []byte("es"))
	otherES[3] = -35
	for name, bad := range map[string]map[int64]any{
		"no alg":        noAlg,
		"no kid":        noKid,
		"ml-dsa-65":     edited(3, -49),
		"short pub":     edited(-1, pub.Bytes()[1:]),
		"a private key": edited(-2, make([]byte, mldsa.PrivateKeySize)),
		"another kty":   edited(1, 1),
		"ec2 for es384": otherES,
	} {
		t.Run(name, func(t *testing.T) {
			_, err := decodeCOSEKeySet(encodeKeySet(t, bad))
			require.Error(t, err)
			keys, err := decodeCOSEKeySet(encodeKeySet(t, bad, good))
			require.NoError(t, err)
			require.Len(t, keys, 1)
			assert.Equal(t, algorithmES256, keys[0].name)
		})
	}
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
	esToken := signCWT(t, esPriv, es, standardClaims("i", "a", "s", time.Hour), nil)
	pqToken := signMLDSACWT(t, pq, nil, nil)
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.NoError(t, err)

	status = http.StatusBadGateway
	expire()
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.Error(t, err)

	status, body = http.StatusOK, encodeKeySet(t, mldsaCOSEKey(pq.PublicKey()))
	_, err = v.VerifyCWTClaims(t.Context(), esToken)
	require.Error(t, err)
	_, err = v.VerifyCWTClaims(t.Context(), pqToken)
	require.NoError(t, err)
}
