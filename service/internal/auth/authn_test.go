package auth

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/creasty/defaults"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	sdkAudit "github.com/opentdf/platform/sdk/audit"
	sdkauth "github.com/opentdf/platform/sdk/auth"
	"github.com/opentdf/platform/sdk/httputil"
	"github.com/opentdf/platform/service/internal/server/memhttp"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type AuthSuite struct {
	suite.Suite
	server *httptest.Server
	// CWT bearer-token signing material. priv signs the CWTs the tests mint;
	// kid is the COSE key id the server advertises in its key set.
	priv *ecdsa.PrivateKey
	kid  []byte
	auth *Authentication
}

type FakeAccessTokenSource struct {
	dpopKey     jwk.Key
	accessToken string
}

type FakeAccessServiceServer struct {
	clientID    string
	accessToken []string
	dpopKey     jwk.Key
	kas.UnimplementedAccessServiceServer
}

func (f *FakeAccessServiceServer) PublicKey(_ context.Context, _ *connect.Request[kas.PublicKeyRequest]) (*connect.Response[kas.PublicKeyResponse], error) {
	return &connect.Response[kas.PublicKeyResponse]{Msg: &kas.PublicKeyResponse{}}, status.Error(codes.Unauthenticated, "no public key for you")
}

func (f *FakeAccessServiceServer) LegacyPublicKey(_ context.Context, _ *connect.Request[kas.LegacyPublicKeyRequest]) (*connect.Response[wrapperspb.StringValue], error) {
	return &connect.Response[wrapperspb.StringValue]{Msg: &wrapperspb.StringValue{}}, nil
}

func (f *FakeAccessServiceServer) Rewrap(ctx context.Context, req *connect.Request[kas.RewrapRequest]) (*connect.Response[kas.RewrapResponse], error) {
	f.accessToken = req.Header()["Authorization"]
	f.dpopKey = ctxAuth.GetJWKFromContext(ctx, logger.CreateTestLogger())
	inbound := true
	f.clientID, _ = ctxAuth.GetClientIDFromContext(ctx, inbound)

	return &connect.Response[kas.RewrapResponse]{Msg: &kas.RewrapResponse{}}, nil
}

type FakeTokenSource struct {
	key         jwk.Key
	accessToken string
}

func (fts *FakeTokenSource) AccessToken(context.Context, *http.Client) (sdkauth.AccessToken, error) {
	return sdkauth.AccessToken(fts.accessToken), nil
}

func (fts *FakeTokenSource) MakeToken(f func(jwk.Key) ([]byte, error)) ([]byte, error) {
	if fts.key == nil {
		return nil, errors.New("no such key")
	}
	return f(fts.key)
}

func (fake FakeAccessTokenSource) AccessToken() (sdkauth.AccessToken, error) {
	return sdkauth.AccessToken(fake.accessToken), nil
}

func (fake FakeAccessTokenSource) MakeToken(tokenMaker func(jwk.Key) ([]byte, error)) ([]byte, error) {
	return tokenMaker(fake.dpopKey)
}

func (s *AuthSuite) SetupTest() {
	// Generate the EC P-256 signing key and a small COSE Key Set wrapping
	// its public half. Helpers come from cwt_verifier_test.go (same package).
	priv, kid := newP256(s.T())
	s.priv = priv
	s.kid = kid
	keySetCBOR := coseKeySetFromPub(s.T(), &priv.PublicKey, kid)

	// Fake IdP — serves OIDC discovery (with the cose_keys_uri extension so
	// NewAuthenticator can find the key set) and the COSE Key Set itself.
	// JWKS is still served (empty) so anything that consults the discovery
	// doc and follows jwks_uri sees a well-formed response, even though the
	// platform now verifies bearers as CWTs.
	s.server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w,
				`{"issuer":%q,"jwks_uri":%q,"cose_keys_uri":%q}`,
				s.server.URL, s.server.URL+"/jwks", s.server.URL+"/cose-keys")
		case "/cose-keys":
			w.Header().Set("Content-Type", "application/cose-key-set+cbor")
			_, _ = w.Write(keySetCBOR)
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))

	policyCfg := PolicyConfig{
		ClientIDClaim: "cid",
	}
	err := defaults.Set(&policyCfg)
	s.Require().NoError(err)

	auth, err := NewAuthenticator(
		context.Background(),
		Config{
			AuthNConfig: AuthNConfig{
				EnforceDPoP: true,
				Issuer:      s.server.URL,
				Audience:    "test",
				DPoPSkew:    time.Hour,
				TokenSkew:   time.Minute,
				Policy:      policyCfg,
			},
			PublicRoutes: []string{
				"/public",
				"/public2/*",
				"/public3/static",
				"/static/*",
				"/static/*/*",
				"/static-doublestar/**",
				"/static-doublestar2/**/*",
				"/static-doublestar3/*/**",
				"/static-doublestar4/x/**",
			},
		},
		logger.CreateTestLogger(),
		func(_ string, _ any) error { return nil },
	)

	s.Require().NoError(err)

	s.auth = auth
}

func (s *AuthSuite) TearDownTest() {
	s.server.Close()
}

func TestAuthSuite(t *testing.T) {
	suite.Run(t, new(AuthSuite))
}

func TestNormalizeUrl(t *testing.T) {
	for _, tt := range []struct {
		origin, path, out string
	}{
		{"http://localhost", "/", "http://localhost/"},
		{"https://localhost", "/somewhere", "https://localhost/somewhere"},
		{"http://localhost", "", "http://localhost"},
	} {
		t.Run(tt.origin+tt.path, func(t *testing.T) {
			u, err := url.Parse(tt.path)
			require.NoError(t, err)
			s := normalizeURL(tt.origin, u)
			assert.Equal(t, s, tt.out)
		})
	}
}

func (s *AuthSuite) Test_IPCUnaryServerInterceptor() {
	// Mock the checkToken method to return a valid token and context
	mockToken := jwt.New()
	err := mockToken.Set("cid", "mockClientID")
	s.Require().NoError(err)

	type contextKey string
	mockCtx := context.WithValue(context.Background(), contextKey("mockKey"), "mockValue")
	s.auth._testCheckTokenFunc = func(_ context.Context, authHeader []string, _ receiverInfo, _ []string, _ []string) (jwt.Token, context.Context, error) {
		if len(authHeader) == 0 {
			return nil, nil, errors.New("missing authorization header")
		}
		if authHeader[0] != "Bearer valid" {
			return nil, nil, errors.New("unauthenticated")
		}
		return mockToken, mockCtx, nil
	}

	// Test ipcReauthCheck directly
	validAuthHeader := http.Header{}
	validAuthHeader.Add("Authorization", "Bearer valid")
	t1Path := "/kas.AccessService/Rewrap"
	nextCtx, err := s.auth.ipcReauthCheck(context.Background(), t1Path, validAuthHeader)
	s.Require().NoError(err)
	s.Require().NotNil(nextCtx)
	s.Equal("mockValue", nextCtx.Value(contextKey("mockKey")))

	inbound := true
	clientID, err := ctxAuth.GetClientIDFromContext(nextCtx, inbound)
	s.Require().NoError(err)
	s.Equal("mockClientID", clientID)

	// Test with a route not requiring reauthorization
	nextCtx, err = s.auth.ipcReauthCheck(context.Background(), "/kas.AccessService/PublicKey", nil)
	s.Require().NoError(err)
	s.Require().NotNil(nextCtx)
	s.Nil(nextCtx.Value(contextKey("mockKey")))

	// Test with missing authorization header
	_, err = s.auth.ipcReauthCheck(context.Background(), "/kas.AccessService/Rewrap", nil)
	s.Require().Error(err)
	s.Contains(err.Error(), "missing authorization header")

	// Test with invalid token
	unauthHeader := http.Header{}
	unauthHeader.Add("Authorization", "Bearer invalid")
	_, err = s.auth.ipcReauthCheck(context.Background(), "/kas.AccessService/Rewrap", unauthHeader)
	s.Require().Error(err)
	s.Contains(err.Error(), "unauthenticated")
}

func (s *AuthSuite) Test_ConnectUnaryServerInterceptor_ClientIDPropagated() {
	// Default policy ClientIDClaim is "azp"; we set it as a custom CWT
	// text-label claim so getClientIDFromToken can extract it after the
	// CWT verifier hydrates a jwt.Token. realm_access.roles is included so
	// any role provider that defaults to it has data to read.
	bearer := s.mintCWT(map[string]any{
		"azp":          "test-client-id",
		"realm_access": map[string]any{"roles": []any{"opentdf-standard"}},
	})

	policyCfg := new(PolicyConfig)
	err := defaults.Set(policyCfg)
	s.Require().NoError(err)

	authnConfig := AuthNConfig{
		Issuer:   s.server.URL,
		Audience: "test",
		Policy:   *policyCfg,
	}
	config := Config{
		AuthNConfig: authnConfig,
	}
	auth, err := NewAuthenticator(s.T().Context(), config, logger.CreateTestLogger(), func(_ string, _ any) error { return nil })
	s.Require().NoError(err)

	// Create a minimal connect server setup to properly test the interceptor
	// This is necessary because connect requests need proper procedure routing
	interceptor := connect.WithInterceptors(auth.ConnectUnaryServerInterceptor())

	fakeServer := &FakeAccessServiceServer{}
	mux := http.NewServeMux()
	path, handler := kasconnect.NewAccessServiceHandler(fakeServer, interceptor)
	mux.Handle(path, handler)

	server := memhttp.New(mux)
	defer server.Close()

	// Create a connect client that sends a Bearer token
	conn, _ := grpc.NewClient("passthrough://bufconn", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return server.Listener.DialContext(ctx, "tcp", "http://localhost:8080")
	}), grpc.WithTransportCredentials(insecure.NewCredentials()))

	client := kas.NewAccessServiceClient(conn)

	// Make the request
	_, err = client.Rewrap(metadata.AppendToOutgoingContext(s.T().Context(), "authorization", "Bearer "+bearer), &kas.RewrapRequest{})
	s.Require().NoError(err)

	// Assert that the client ID was properly extracted and set in the context
	s.Equal("test-client-id", fakeServer.clientID)
}

// NOTE: Tests that asserted jwx error strings for expired / missing-iss /
// invalid-iss / missing-aud / invalid-aud have been removed. Token-format
// claim validation is now exclusively CWTVerifier's responsibility and is
// covered by cwt_verifier_test.go (see TestCWTVerifier_*Claim* there). The
// auth middleware just propagates whatever error the verifier returns.

func (s *AuthSuite) Test_MuxHandler_When_Authorization_Header_Missing_Expect_Error() {
	handler := s.auth.MuxHandler(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {}))
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	s.Equal(http.StatusUnauthorized, rec.Code)
	s.Equal("missing authorization header\n", rec.Body.String())
}

func (s *AuthSuite) Test_UnaryServerInterceptor_When_Authorization_Header_Missing_Expect_Error() {
	// Create the interceptor
	interceptor := s.auth.ConnectUnaryServerInterceptor()

	// Create a dummy next handler
	next := func(_ context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		// Return a dummy response
		return connect.NewResponse[string](nil), nil
	}

	// Create a request
	req := connect.NewRequest[string](nil)

	_, err := interceptor(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
		return next(ctx, req)
	})(context.Background(), req)

	s.Require().Error(err)

	connectErr := connect.NewError(connect.CodeUnauthenticated, errors.New("missing authorization header"))

	s.Require().ErrorAs(err, &connectErr)
}

func (s *AuthSuite) Test_CheckToken_When_Authorization_Header_Invalid_Expect_Error() {
	_, _, err := s.auth.checkToken(context.Background(), []string{"BPOP "}, receiverInfo{}, nil, nil)
	s.Require().Error(err)
	s.Equal("not of type bearer or dpop", err.Error())
}

func (s *AuthSuite) Test_CheckToken_When_Valid_No_DPoP_Expect_Error() {
	// Default suite config enforces DPoP. A bearer with no `cnf` claim
	// should be rejected before any access decision is made.
	bearer := s.mintCWT(map[string]any{"cid": "client1"})
	_, _, err := s.auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, nil)
	s.Require().Error(err)
	s.Require().Contains(err.Error(), "dpop")
}

type dpopTestCase struct {
	key              jwk.Key
	actualSigningKey jwk.Key
	accessToken      []byte
	alg              jwa.SignatureAlgorithm
	typ              string
	htm              string
	htu              string
	ath              string
	iat              time.Time
	errorMessage     string
}

func (s *AuthSuite) TestInvalid_DPoP_Cases() {
	// DPoP *proofs* remain JWTs per RFC 9449. The access token they're
	// bound to is now a CWT. So we mint a CWT bearer with a `cnf.jkt`
	// matching the DPoP proof's key thumbprint, and an RSA key for the
	// DPoP proof itself.
	dpopRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	dpopKey, err := jwk.FromRaw(dpopRaw)
	s.Require().NoError(err)
	s.Require().NoError(dpopKey.Set(jwk.AlgorithmKey, jwa.RS256))

	dpopPublic, err := dpopKey.PublicKey()
	s.Require().NoError(err)
	thumbprint, err := dpopKey.Thumbprint(crypto.SHA256)
	s.Require().NoError(err)
	jkt := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(thumbprint)

	signedTok := s.mintCWT(map[string]any{
		"cid": "client2",
		"cnf": map[string]any{"jkt": jkt},
	})
	signedTokWithNoCNF := s.mintCWT(map[string]any{
		"cid": "client2",
	})

	otherKeyRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	otherKey, err := jwk.FromRaw(otherKeyRaw)
	s.Require().NoError(err)
	otherKeyPublic, err := otherKey.PublicKey()
	s.Require().NoError(err)
	s.Require().NoError(otherKey.Set(jwk.AlgorithmKey, jwa.RS256))

	signedTokBytes := []byte(signedTok)
	signedTokNoCNFBytes := []byte(signedTokWithNoCNF)
	testCases := []dpopTestCase{
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "", time.Now().Add(time.Hour * -100), "the DPoP JWT has expired"},
		{dpopKey, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "", time.Now(), "cannot use a private key for DPoP"},
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "a weird type", http.MethodPost, "/a/path", "", time.Now(), "invalid typ on DPoP JWT: a weird type"},
		{dpopPublic, otherKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "", time.Now(), "failed to verify signature on DPoP JWT"},
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/different/path", "", time.Now(), "incorrect `htu` claim in DPoP JWT"},
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", "POSTERS", "/a/path", "", time.Now(), "incorrect `htm` claim in DPoP JWT"},
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "bad ath", time.Now(), "incorrect `ath` claim in DPoP JWT"},
		{dpopPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "bad iat", time.Now().Add(2 * time.Hour), "\"iat\" not satisfied"},
		{
			otherKeyPublic, dpopKey, signedTokBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "", time.Now(),
			"the `jkt` from the DPoP JWT didn't match the thumbprint from the access token",
		},
		{
			dpopPublic, dpopKey, signedTokNoCNFBytes, jwa.RS256, "dpop+jwt", http.MethodPost, "/a/path", "", time.Now(),
			"missing `cnf` claim in access token",
		},
	}

	for _, testCase := range testCases {
		s.Run(testCase.errorMessage, func() {
			dpopToken := makeDPoPToken(s.T(), testCase)
			_, _, err = s.auth.checkToken(
				context.Background(),
				[]string{"DPoP " + string(testCase.accessToken)},
				receiverInfo{
					u: []string{"/a/path"},
					m: []string{http.MethodPost},
				},
				[]string{dpopToken},
				nil,
			)

			s.Require().Error(err)
			s.Contains(err.Error(), testCase.errorMessage)
		})
	}
}

func (s *AuthSuite) TestDPoPEndToEnd_GRPC() {
	// As in TestInvalid_DPoP_Cases: DPoP proof stays as a JWT, the access
	// token is now a CWT carrying the matching jkt in its cnf claim.
	dpopKeyRaw, err := rsa.GenerateKey(rand.Reader, 2048)
	s.Require().NoError(err)
	dpopKey, err := jwk.FromRaw(dpopKeyRaw)
	s.Require().NoError(err)
	s.Require().NoError(dpopKey.Set(jwk.AlgorithmKey, jwa.RS256))

	thumbprint, err := dpopKey.Thumbprint(crypto.SHA256)
	s.Require().NoError(err)
	jkt := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(thumbprint)

	signedTok := s.mintCWT(map[string]any{
		"cid":          "client-123",
		"realm_access": map[string]any{"roles": []any{"opentdf-standard"}},
		"cnf":          map[string]any{"jkt": jkt},
	})

	interceptor := connect.WithInterceptors(s.auth.ConnectUnaryServerInterceptor())

	fakeServer := &FakeAccessServiceServer{}

	mux := http.NewServeMux()
	path, handler := kasconnect.NewAccessServiceHandler(fakeServer, interceptor)
	mux.Handle(path, handler)

	server := memhttp.New(mux)
	defer server.Close()

	addingInterceptor := sdkauth.NewTokenAddingInterceptorWithClient(&FakeTokenSource{
		key:         dpopKey,
		accessToken: signedTok,
	}, httputil.SafeHTTPClientWithTLSConfig(&tls.Config{
		MinVersion: tls.VersionTLS12,
	}))

	conn, _ := grpc.NewClient("passthrough://bufconn", grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return server.Listener.DialContext(ctx, "tcp", "http://localhost:8080")
	}), grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithUnaryInterceptor(addingInterceptor.AddCredentials))

	client := kas.NewAccessServiceClient(conn)

	_, err = client.Rewrap(context.Background(), &kas.RewrapRequest{})
	s.Require().NoError(err)

	// interceptor propagated clientID from the token at the configured claim
	s.Equal("client-123", fakeServer.clientID)

	s.NotNil(fakeServer.dpopKey)
	dpopJWKFromRequest, ok := fakeServer.dpopKey.(jwk.RSAPublicKey)
	s.True(ok)
	dpopPublic, err := dpopKey.PublicKey()
	s.Require().NoError(err)
	dpopJWK, ok := dpopPublic.(jwk.RSAPublicKey)
	s.True(ok)

	s.Equal(dpopJWK.Algorithm(), dpopJWKFromRequest.Algorithm())
	s.Equal(dpopJWK.E(), dpopJWKFromRequest.E())
	s.Equal(dpopJWK.N(), dpopJWKFromRequest.N())
}

func makeDPoPToken(t *testing.T, tc dpopTestCase) string {
	jtiBytes := make([]byte, sdkauth.JTILength)
	_, err := rand.Read(jtiBytes)
	if err != nil {
		t.Fatalf("error creating jti for dpop jwt: %v", err)
	}

	headers := jws.NewHeaders()
	err = headers.Set(jws.JWKKey, tc.key)
	if err != nil {
		t.Fatalf("error setting the key on the DPoP token: %v", err)
	}
	err = headers.Set(jws.TypeKey, tc.typ)
	if err != nil {
		t.Fatalf("error setting the type on the DPoP token: %v", err)
	}
	err = headers.Set(jws.AlgorithmKey, tc.alg)
	if err != nil {
		t.Fatalf("error setting the algorithm on the DPoP token: %v", err)
	}

	var ath string
	if tc.ath == "" {
		h := sha256.New()
		h.Write(tc.accessToken)
		ath = base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(h.Sum(nil))
	} else {
		ath = tc.ath
	}

	b := jwt.NewBuilder().
		Claim("htu", tc.htu).
		Claim("htm", tc.htm).
		Claim("ath", ath).
		Claim("jti", base64.StdEncoding.EncodeToString(jtiBytes))

	if tc.iat.IsZero() {
		b = b.IssuedAt(time.Now())
	} else {
		b = b.IssuedAt(tc.iat)
	}

	dpopTok, err := b.Build()
	if err != nil {
		t.Fatalf("error creating dpop jwt: %v", err)
	}

	signedToken, err := jwt.Sign(dpopTok, jwt.WithKey(tc.actualSigningKey.Algorithm(), tc.actualSigningKey, jws.WithProtectedHeaders(headers)))
	if err != nil {
		t.Fatalf("error signing dpop jwt: %v", err)
		return ""
	}
	return string(signedToken)
}

func (s *AuthSuite) Test_Allowing_Auth_With_No_DPoP() {
	authnConfig := AuthNConfig{
		EnforceDPoP: false,
		Issuer:      s.server.URL,
		Audience:    "test",
	}
	config := Config{}
	config.AuthNConfig = authnConfig
	auth, err := NewAuthenticator(context.Background(), config, logger.CreateTestLogger(),
		func(_ string, _ any) error { return nil },
	)
	s.Require().NoError(err)

	// CWT without a `cnf` claim — enforceDPoP=false above means the
	// middleware accepts it and proceeds with no DPoP key bound.
	bearer := s.mintCWT(map[string]any{"cid": "client1"})
	_, ctx, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, nil)
	s.Require().NoError(err)
	s.Require().Nil(ctxAuth.GetJWKFromContext(ctx, logger.CreateTestLogger()))
}

func (s *AuthSuite) Test_PublicPath_Matches() {
	// Passing routes
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public2/test")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public3/static")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public2/")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static/test")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static/test/next")))

	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static-doublestar/test")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static-doublestar2/test/next")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static-doublestar3/test/next")))
	s.Require().True(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/static-doublestar4/x/test/next")))

	// Failing routes
	s.Require().False(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public3/")))
	s.Require().False(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public2")))
	s.Require().False(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/private")))
	s.Require().False(slices.ContainsFunc(s.auth.publicRoutes, s.auth.isPublicRoute("/public2/test/fail")))
}

func (s *AuthSuite) Test_GetAction() {
	cases := []struct {
		method   string
		expected string
	}{
		{"GetSomething", ActionRead},
		{"CreateSomething", ActionWrite},
		{"UpdateSomething", ActionWrite},
		{"AssignSomething", ActionWrite},
		{"DeleteSomething", ActionDelete},
		{"RemoveSomething", ActionDelete},
		{"DeactivateSomething", ActionDelete},
		{"ListSomething", ActionRead},
		{"UnsafeDelete", ActionUnsafe},
		{"UnsafeUpdate", ActionUnsafe},
		{"UnsafeActivate", ActionUnsafe},
		{"UnsafeReactivate", ActionUnsafe},
		{"DoSomething", ActionOther},
	}
	for _, c := range cases {
		s.Equal(c.expected, getAction(c.method))
	}
}

func Test_GetClientIDFromToken(t *testing.T) {
	tests := []struct {
		name             string
		claims           map[string]interface{}
		clientIDClaim    string
		expectedClientID string
		expectedErr      error
		expectError      bool
	}{
		{
			name: "Happy Path - simple claim",
			claims: map[string]interface{}{
				"cid": "test-client-id",
			},
			clientIDClaim:    "cid",
			expectedClientID: "test-client-id",
			expectError:      false,
		},
		{
			name: "Happy Path - different claim name",
			claims: map[string]interface{}{
				"client": "test-client-id",
			},
			clientIDClaim:    "client",
			expectedClientID: "test-client-id",
			expectError:      false,
		},
		{
			name: "Happy Path - dot notation",
			claims: map[string]interface{}{
				"client": map[string]interface{}{
					"info": map[string]interface{}{
						"id": "test-client-id",
					},
				},
			},
			clientIDClaim:    "client.info.id",
			expectedClientID: "test-client-id",
			expectError:      false,
		},
		{
			name:             "Error - no client ID claim configured",
			claims:           map[string]interface{}{"cid": "test"},
			clientIDClaim:    "", // empty claim name
			expectedClientID: "",
			expectedErr:      ErrClientIDClaimNotConfigured,
			expectError:      true,
		},
		{
			name: "Error - claim not found",
			claims: map[string]interface{}{
				"other-claim": "some-value",
			},
			clientIDClaim:    "cid",
			expectedClientID: "",
			expectedErr:      ErrClientIDClaimNotFound,
			expectError:      true,
		},
		{
			name: "Error - claim is not a string (int)",
			claims: map[string]interface{}{
				"cid": 12345,
			},
			clientIDClaim:    "cid",
			expectedClientID: "",
			expectedErr:      ErrClientIDClaimNotString,
			expectError:      true,
		},
		{
			name: "Error - claim is not a string (bool)",
			claims: map[string]interface{}{
				"cid": true,
			},
			clientIDClaim:    "cid",
			expectedClientID: "",
			expectedErr:      ErrClientIDClaimNotString,
			expectError:      true,
		},
		{
			name: "Error - claim is not a string (object)",
			claims: map[string]interface{}{
				"cid": map[string]interface{}{"nested": "value"},
			},
			clientIDClaim:    "cid",
			expectedClientID: "",
			expectedErr:      ErrClientIDClaimNotString,
			expectError:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			auth := &Authentication{
				oidcConfiguration: AuthNConfig{
					Policy: PolicyConfig{
						ClientIDClaim: tt.clientIDClaim,
					},
				},
			}

			tok := jwt.New()
			for k, v := range tt.claims {
				err := tok.Set(k, v)
				require.NoError(t, err)
			}

			clientID, err := auth.getClientIDFromToken(t.Context(), tok)

			assert.Equal(t, tt.expectedClientID, clientID)

			if tt.expectError {
				require.Error(t, err)
				assert.ErrorIs(t, err, tt.expectedErr)
			} else {
				require.NoError(t, err)
			}
		})
	}
}

// mintCWT signs a CWT access token for these tests, using the suite's
// EC P-256 key and the kid that the fake IdP advertises in its COSE Key
// Set. `custom` overlays text-label claims on top of the standard
// iss/aud/sub/exp/iat claims (e.g. set "cid" for client-id propagation
// tests, or "cnf" for DPoP).
func (s *AuthSuite) mintCWT(custom map[string]any) string {
	claims := standardClaims(s.server.URL, "test", "user-1", time.Hour)
	return signCWT(s.T(), s.priv, s.kid, claims, custom)
}

// TestActorToken covers X-Actor-Token enforcement against the bearer's
// `act` claim. Standalone (not a suite method) so `go test -run
// TestActorToken` selects exactly this test and its subtests.
func TestActorToken(t *testing.T) {
	priv, kid := newP256(t)
	keySetCBOR := coseKeySetFromPub(t, &priv.PublicKey, kid)

	// Fake IdP serving OIDC discovery + the COSE Key Set, mirroring
	// AuthSuite.SetupTest. Declared as a var so the handler closure can
	// reference srv.URL once it's assigned (no request arrives before then).
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			w.Header().Set("Content-Type", "application/json")
			_, _ = fmt.Fprintf(w,
				`{"issuer":%q,"jwks_uri":%q,"cose_keys_uri":%q}`,
				srv.URL, srv.URL+"/jwks", srv.URL+"/cose-keys")
		case "/cose-keys":
			w.Header().Set("Content-Type", "application/cose-key-set+cbor")
			_, _ = w.Write(keySetCBOR)
		case "/jwks":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"keys":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	policyCfg := PolicyConfig{}
	require.NoError(t, defaults.Set(&policyCfg))
	policyCfg.ClientIDClaim = "cid"
	auth, err := NewAuthenticator(
		context.Background(),
		Config{
			AuthNConfig: AuthNConfig{
				EnforceDPoP: false,
				Issuer:      srv.URL,
				Audience:    "test",
				Policy:      policyCfg,
				DPoPSkew:    time.Hour,
			},
		},
		logger.CreateTestLogger(),
		func(_ string, _ any) error { return nil },
	)
	require.NoError(t, err)

	// mint signs a CWT with the given subject and custom text-label claims,
	// using the key the fake IdP's COSE Key Set advertises.
	mint := func(sub string, custom map[string]any) string {
		return signCWT(t, priv, kid, standardClaims(srv.URL, "test", sub, time.Hour), custom)
	}

	t.Run("actor authorized via bearer's act claim passes and is recorded in context", func(t *testing.T) {
		bearer := mint("user-1", map[string]any{
			"act": []any{map[string]any{"sub": "https://arks.test"}},
		})
		actorTok := mint("https://arks.test", nil)

		_, ctx, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{actorTok})
		require.NoError(t, err)
		assert.Equal(t, "https://arks.test", ctxAuth.GetActorSubjectFromContext(ctx))
	})

	t.Run("the audit actor is the bearer's subject on every path", func(t *testing.T) {
		const procedure = "/kas.AccessService/Rewrap"
		bearer := mint("user-1", map[string]any{
			"cid":          "client-1",
			"realm_access": map[string]any{"roles": []any{"opentdf-admin"}},
			"act":          []any{map[string]any{"sub": "https://arks.test"}},
		})
		setHeaders := func(h http.Header) {
			h.Set("Authorization", "Bearer "+bearer)
			h.Set("X-Actor-Token", mint("https://arks.test", nil))
			h.Set(sdkAudit.ActorIDHeaderKey.String(), "user-2")
		}
		var recorded string
		record := func(ctx context.Context) { recorded = audit.GetAuditDataFromContext(ctx).ActorID }
		audited := audit.ContextServerInterceptor(slog.New(slog.DiscardHandler))
		ipc := *auth
		ipc.ipcReauthRoutes = []string{procedure}

		for name, interceptor := range map[string]connect.Interceptor{
			"connect":    auth.ConnectUnaryServerInterceptor(),
			"in-process": ipc.IPCUnaryServerInterceptor(),
		} {
			t.Run(name, func(t *testing.T) {
				recorded = ""
				mux := http.NewServeMux()
				mux.Handle(procedure, connect.NewUnaryHandler(procedure,
					func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
						record(ctx)
						return connect.NewResponse(&emptypb.Empty{}), nil
					}, connect.WithInterceptors(interceptor, audited)))
				server := httptest.NewServer(mux)
				defer server.Close()
				req := connect.NewRequest(&emptypb.Empty{})
				setHeaders(req.Header())
				_, err := connect.NewClient[emptypb.Empty, emptypb.Empty](server.Client(), server.URL+procedure).CallUnary(t.Context(), req)
				require.NoError(t, err)
				assert.Equal(t, "user-1", recorded)
			})
		}

		t.Run("http", func(t *testing.T) {
			recorded = ""
			req := httptest.NewRequest(http.MethodPost, "/kas/v2/rewrap", nil)
			setHeaders(req.Header)
			rec := httptest.NewRecorder()
			auth.MuxHandler(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { record(r.Context()) })).ServeHTTP(rec, req)
			assert.Equal(t, http.StatusOK, rec.Code)
			assert.Equal(t, "user-1", recorded)
		})
	})

	t.Run("so it is with a DPoP-bound bearer", func(t *testing.T) {
		raw, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		key, err := jwk.FromRaw(raw)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.RS256))
		public, err := key.PublicKey()
		require.NoError(t, err)
		thumbprint, err := public.Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		bearer := mint("user-1", map[string]any{
			"act": []any{map[string]any{"sub": "https://arks.test"}},
			"cnf": map[string]any{"jkt": base64.RawURLEncoding.EncodeToString(thumbprint)},
		})
		proof := makeDPoPToken(t, dpopTestCase{
			key: public, actualSigningKey: key, accessToken: []byte(bearer), alg: jwa.RS256,
			typ: dpopJWTType, htm: http.MethodPost, htu: "/a/path", iat: time.Now(),
		})

		_, ctx, err := auth.checkToken(t.Context(), []string{"DPoP " + bearer},
			receiverInfo{u: []string{"/a/path"}, m: []string{http.MethodPost}}, []string{proof}, []string{mint("https://arks.test", nil)})
		require.NoError(t, err)
		assert.Equal(t, "https://arks.test", ctxAuth.GetActorSubjectFromContext(ctx))
		assert.Equal(t, "user-1", audit.GetAuditDataFromContext(ctx).ActorID)
	})

	t.Run("a bearer with no subject is rejected", func(t *testing.T) {
		_, _, err := auth.checkToken(t.Context(), []string{"Bearer " + mint("", nil)}, receiverInfo{}, nil, nil)
		require.ErrorContains(t, err, "token has no subject")
	})

	t.Run("a refused sign-in is logged once, without the credentials", func(t *testing.T) {
		const procedure = "/kas.AccessService/Rewrap"
		token := mint("user-1", nil)
		dpopBearer := mint("user-1", map[string]any{"cnf": map[string]any{"jkt": "thumbprint"}})
		proof := "proof-" + token
		logging := *auth
		logging.ipcReauthRoutes = []string{procedure}
		httpCall := func(h http.Handler, headers http.Header) {
			req := httptest.NewRequest(http.MethodPost, procedure, strings.NewReader("{}"))
			req.Header = headers
			req.Header.Set("Content-Type", "application/json")
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			assert.Equal(t, http.StatusUnauthorized, rec.Code)
		}
		for name, call := range map[string]func(http.Header){
			"http": func(h http.Header) { httpCall(logging.MuxHandler(http.NotFoundHandler()), h) },
			"connect": func(h http.Header) {
				_, handler := kasconnect.NewAccessServiceHandler(&kasconnect.UnimplementedAccessServiceHandler{},
					connect.WithInterceptors(logging.ConnectUnaryServerInterceptor()))
				httpCall(handler, h)
			},
			"in-process": func(h http.Header) {
				_, err := logging.ipcReauthCheck(t.Context(), procedure, h)
				assert.Equal(t, connect.CodeUnauthenticated, connect.CodeOf(err))
			},
		} {
			for header, reason := range map[string]string{
				token:                "not of type bearer or dpop",
				"Basic " + token:     "not of type bearer or dpop",
				"Bearer x" + token:   "cwt: ",
				"Bearer !" + token:   "not valid base64",
				"DPoP " + dpopBearer: "invalid DPoP JWT",
			} {
				t.Run(name+" "+reason, func(t *testing.T) {
					buf := &bytes.Buffer{}
					logging.logger = &logger.Logger{Logger: slog.New(slog.NewJSONHandler(buf, nil))}
					call(http.Header{"Authorization": {header}, "Dpop": {proof}})

					var line map[string]any
					require.NoError(t, json.Unmarshal(buf.Bytes(), &line), "want one line, got %q", buf.String())
					assert.Equal(t, "WARN", line["level"])
					assert.Equal(t, "unauthenticated", line["msg"])
					assert.Contains(t, line["error"], reason)
					assert.Equal(t, procedure, line["route"])
					for _, secret := range []string{token, dpopBearer} {
						assert.NotContains(t, buf.String(), secret[:12])
						assert.NotContains(t, buf.String(), secret[len(secret)-12:])
					}
				})
			}
		}
	})

	newDPoPKey := func(t *testing.T) (jwk.Key, jwk.Key) {
		t.Helper()
		raw, err := rsa.GenerateKey(rand.Reader, 2048)
		require.NoError(t, err)
		key, err := jwk.FromRaw(raw)
		require.NoError(t, err)
		require.NoError(t, key.Set(jwk.AlgorithmKey, jwa.RS256))
		public, err := key.PublicKey()
		require.NoError(t, err)
		return key, public
	}
	thumbprintOf := func(t *testing.T, key jwk.Key) string {
		t.Helper()
		sum, err := key.Thumbprint(crypto.SHA256)
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(sum)
	}
	// logged gives a copy of auth and what it logs.
	logged := func() (*Authentication, *bytes.Buffer) {
		buf := &bytes.Buffer{}
		logging := *auth
		logging.logger = &logger.Logger{Logger: slog.New(slog.NewJSONHandler(buf, nil))}
		return &logging, buf
	}

	t.Run("a refusal logs the path, not the query, origin or host", func(t *testing.T) {
		key, public := newDPoPKey(t)
		bearer := mint("user-1", map[string]any{"cnf": map[string]any{"jkt": thumbprintOf(t, public)}})
		proof := makeDPoPToken(t, dpopTestCase{
			key: public, actualSigningKey: key, accessToken: []byte(bearer), alg: jwa.RS256,
			typ: dpopJWTType, htm: http.MethodPost, htu: "https://other.example/?secret-htu", iat: time.Now(),
		})
		for name, headers := range map[string]http.Header{
			"bad token":       {"Authorization": {"Bearer x"}},
			"valid token":     {"Authorization": {"DPoP " + bearer}, "Dpop": {proof}},
			"no proof at all": {"Authorization": {"DPoP " + bearer}},
		} {
			for _, origin := range []string{"", "%zz", "https://user:secret-pass@origin.example/?secret-origin"} {
				t.Run(name+" "+origin, func(t *testing.T) {
					logging, buf := logged()
					req := httptest.NewRequest(http.MethodPost, "/thing?access_token=secret-query", nil)
					req.Host = "secret-host.example"
					req.Header = headers.Clone()
					if origin != "" {
						req.Header.Set("Origin", origin)
					}
					rec := httptest.NewRecorder()
					logging.MuxHandler(http.NotFoundHandler()).ServeHTTP(rec, req)
					assert.Equal(t, http.StatusUnauthorized, rec.Code)

					var line map[string]any
					require.NoError(t, json.Unmarshal(buf.Bytes(), &line), "want one line, got %q", buf.String())
					assert.Equal(t, "/thing", line["route"])
					assert.NotContains(t, buf.String(), "secret")
					assert.NotContains(t, buf.String(), "origin.example")
				})
			}
		}
	})

	t.Run("a refused proof's key is not identified", func(t *testing.T) {
		_, bound := newDPoPKey(t)
		key, public := newDPoPKey(t)
		bearer := mint("user-1", map[string]any{"cnf": map[string]any{"jkt": thumbprintOf(t, bound)}})
		proof := makeDPoPToken(t, dpopTestCase{
			key: public, actualSigningKey: key, accessToken: []byte(bearer), alg: jwa.RS256,
			typ: dpopJWTType, htm: http.MethodPost, htu: "/a/path", iat: time.Now(),
		})
		logging, buf := logged()
		_, _, err := logging.checkToken(t.Context(), []string{"DPoP " + bearer},
			receiverInfo{u: []string{"/a/path"}, m: []string{http.MethodPost}}, []string{proof}, nil)
		require.ErrorContains(t, err, "didn't match the thumbprint")
		assert.Contains(t, buf.String(), "didn't match the thumbprint")
		assert.NotContains(t, buf.String(), thumbprintOf(t, bound))
		assert.NotContains(t, buf.String(), thumbprintOf(t, public))
	})

	t.Run("a refused actor token is not logged", func(t *testing.T) {
		for reason, actor := range map[string]string{
			"invalid actor token":  "x" + mint("https://arks.test", nil),
			"actor not authorized": mint("https://arks.test", nil),
			"no subject":           mint("", nil),
		} {
			logging, buf := logged()
			_, _, err := logging.checkToken(t.Context(), []string{"Bearer " + mint("user-1", nil)}, receiverInfo{}, nil, []string{actor})
			require.ErrorContains(t, err, reason)
			assert.Contains(t, buf.String(), reason)
			assert.NotContains(t, buf.String(), actor[:12])
			assert.NotContains(t, buf.String(), actor[len(actor)-12:])
		}
	})

	t.Run("a refusal quoting the request is logged bounded", func(t *testing.T) {
		key, public := newDPoPKey(t)
		bearer := mint("user-1", map[string]any{"cnf": map[string]any{"jkt": "thumbprint"}})
		long := strings.Repeat("x", 100_000)
		proof := makeDPoPToken(t, dpopTestCase{
			key: public, actualSigningKey: key, accessToken: []byte(bearer), alg: jwa.RS256,
			typ: long, htm: http.MethodPost, htu: "/a/path", iat: time.Now(),
		})
		logging, buf := logged()
		_, _, err := logging.checkToken(t.Context(), []string{"DPoP " + bearer},
			receiverInfo{path: "/" + long}, []string{proof}, nil)
		require.ErrorContains(t, err, "invalid typ")
		assert.Contains(t, buf.String(), "invalid typ")
		assert.Less(t, buf.Len(), 1024)
	})

	t.Run("a refusal's text is bounded", func(t *testing.T) {
		assert.Equal(t, "short", boundedText("short", 8))
		assert.Equal(t, "12345678...", boundedText("123456789", 8))
		assert.Equal(t, "1234567...", boundedText("1234567é", 8), "a character cut in two is dropped")
	})

	t.Run("actor not listed in act claim is rejected", func(t *testing.T) {
		bearer := mint("user-1", nil) // no `act` claim at all
		actorTok := mint("https://arks.test", nil)

		_, _, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{actorTok})
		require.ErrorContains(t, err, "actor not authorized")
	})

	t.Run("actor token failing verification is rejected", func(t *testing.T) {
		bearer := mint("user-1", map[string]any{
			"act": []any{map[string]any{"sub": "https://arks.test"}},
		})

		t.Run("garbage token", func(t *testing.T) {
			_, _, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{"not-a-cwt"})
			require.ErrorContains(t, err, "invalid actor token")
		})

		t.Run("wrong signing key", func(t *testing.T) {
			otherPriv, otherKid := newP256(t) // not in the fake IdP's published key set
			badActorTok := signCWT(t, otherPriv, otherKid, standardClaims(srv.URL, "test", "https://arks.test", time.Hour), nil)
			_, _, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{badActorTok})
			require.ErrorContains(t, err, "invalid actor token")
		})
	})

	t.Run("actor token with no subject is rejected", func(t *testing.T) {
		bearer := mint("user-1", map[string]any{"act": []any{map[string]any{"sub": ""}}})
		_, _, err := auth.checkToken(t.Context(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{mint("", nil)})
		require.ErrorContains(t, err, "actor token has no subject")
	})

	t.Run("no actor header behaves exactly as before", func(t *testing.T) {
		bearer := mint("user-1", nil)

		_, ctx, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, nil)
		require.NoError(t, err)
		assert.Empty(t, ctxAuth.GetActorSubjectFromContext(ctx))
	})

	t.Run("actor whose sub equals the bearer's own sub is rejected without an act claim", func(t *testing.T) {
		bearer := mint("user-1", nil) // no `act` claim
		actorTok := mint("user-1", nil)

		_, _, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{actorTok})
		require.ErrorContains(t, err, "actor not authorized")
	})

	t.Run("actor whose sub equals the bearer's own sub passes when act lists it", func(t *testing.T) {
		bearer := mint("user-1", map[string]any{"act": []any{map[string]any{"sub": "user-1"}}})
		actorTok := mint("user-1", nil)

		_, ctx, err := auth.checkToken(context.Background(), []string{"Bearer " + bearer}, receiverInfo{}, nil, []string{actorTok})
		require.NoError(t, err)
		assert.Equal(t, "user-1", ctxAuth.GetActorSubjectFromContext(ctx))
	})
}

// TestActorAuthorized pins actorAuthorized's fail-closed contract directly:
// every malformed/absent shape of the `act` claim must resolve to NOT
// authorized, and only a well-formed {"sub": <matching string>} entry
// authorizes.
func TestActorAuthorized(t *testing.T) {
	const wantSub = "https://arks.test"

	tests := []struct {
		name string
		act  any // nil means the `act` claim is not set at all
		want bool
	}{
		{"claim absent", nil, false},
		{"non-array act claim (bare string)", wantSub, false},
		{"array entry is not a map", []any{"notamap"}, false},
		{"map entry missing sub", []any{map[string]any{"other": "x"}}, false},
		{"map entry sub wrong type", []any{map[string]any{"sub": 42}}, false},
		{"map entry sub is empty string", []any{map[string]any{"sub": ""}}, false},
		{"empty act list", []any{}, false},
		{"well-formed entry for another actor", []any{map[string]any{"sub": "https://other.test"}}, false},
		{"well-formed entry matches", []any{map[string]any{"sub": wantSub}}, true},
		{"match after a non-matching entry", []any{map[string]any{"sub": "https://other.test"}, map[string]any{"sub": wantSub}}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			tok := jwt.New()
			if tt.act != nil {
				require.NoError(t, tok.Set("act", tt.act))
			}
			assert.Equal(t, tt.want, actorAuthorized(tok, wantSub))
		})
	}
}
