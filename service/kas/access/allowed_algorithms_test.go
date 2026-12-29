package access

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/protobuf/encoding/protojson"
)

var everyAlgorithm = []string{security.AlgorithmRSA2048, security.AlgorithmECP256R1, security.AlgorithmMLKEM1024}

func TestDecodeKASConfig_AllowedAlgorithms(t *testing.T) {
	for _, tc := range []struct {
		name, yaml string
		want       []string
	}{
		{"unset", "", nil},
		{"no value", "    allowed_algorithms:\n", nil},
		{"one", "    allowed_algorithms: [\"mlkem:1024\"]\n", []string{"mlkem:1024"}},
		{"every one", "    allowed_algorithms: [\"rsa:2048\", \"ec:secp256r1\", \"mlkem:1024\"]\n", everyAlgorithm},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := kasConfigFrom(t, tc.yaml)
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.AllowedAlgorithms)
		})
	}
	for name, yaml := range map[string]string{
		"an empty list":         "    allowed_algorithms: []\n",
		"an unknown name":       "    allowed_algorithms: [\"mlkem:1024\", mlkem]\n",
		"an unserved size":      "    allowed_algorithms: [\"rsa:4096\"]\n",
		"a plain string":        "    allowed_algorithms: \"mlkem:1024\"\n",
		"a repeated name":       "    allowed_algorithms: [\"mlkem:1024\", \"mlkem:1024\"]\n",
		"key management":        "    allowed_algorithms: [\"mlkem:1024\"]\n    preview: {key_management: true}\n",
		"a keyring without alg": "    allowed_algorithms: [\"mlkem:1024\"]\n    keyring: [{kid: r1}]\n",
		"rsacertid outside":     "    allowed_algorithms: [\"mlkem:1024\"]\n    rsacertid: r1\n",
		"eccertid outside":      "    allowed_algorithms: [\"mlkem:1024\"]\n    eccertid: e1\n",
		"a keyring outside":     "    allowed_algorithms: [\"mlkem:1024\"]\n    keyring: [{kid: r1, alg: \"rsa:2048\"}]\n",
	} {
		t.Run(name+" is refused", func(t *testing.T) {
			_, err := kasConfigFrom(t, yaml)
			require.Error(t, err)
		})
	}
}

func TestDecodeKASConfig_KeyringWithoutAlg(t *testing.T) {
	_, err := kasConfigFrom(t, "    allowed_algorithms: [\"mlkem:1024\"]\n    keyring: [{kid: r1}]\n")
	require.ErrorContains(t, err, `keyring key "r1" has no alg`)
	_, err = kasConfigFrom(t, "    keyring: [{kid: r1}]\n")
	require.NoError(t, err, "alg stays optional without a list")
}

func TestCheckLoadedKeys(t *testing.T) {
	p, _, _ := releasingProvider(t)
	mlkemProvider, _ := newMLKEMProvider(t, true)
	for _, tc := range []struct {
		name    string
		crypto  *security.StandardCrypto
		allowed []string
		ok      bool
	}{
		{"unset allows any key", p.CryptoProvider, nil, true},
		{"an RSA key, RSA allowed", p.CryptoProvider, []string{security.AlgorithmRSA2048}, true},
		{"an RSA key, only ML-KEM allowed", p.CryptoProvider, []string{security.AlgorithmMLKEM1024}, false},
		{"an ML-KEM key, only ML-KEM allowed", mlkemProvider.CryptoProvider, []string{security.AlgorithmMLKEM1024}, true},
		{"no provider, unset", nil, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := KASConfig{AllowedAlgorithms: tc.allowed}
			err := cfg.CheckLoadedKeys(tc.crypto)
			if tc.ok {
				require.NoError(t, err)
				return
			}
			require.ErrorIs(t, err, ErrConfig)
			assert.ErrorContains(t, err, "rsa:2048")
		})
	}
	t.Run("no provider: the keys can't be checked", func(t *testing.T) {
		cfg := KASConfig{AllowedAlgorithms: everyAlgorithm}
		require.ErrorIs(t, cfg.CheckLoadedKeys(nil), ErrConfig)
	})
}

func TestAllowedAlgorithms_ClientSessionKey(t *testing.T) {
	pair, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	ecClient, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	_, dk := newMLKEMProvider(t, true)
	clients := map[string]string{
		security.AlgorithmRSA2048:   rsaPublic,
		security.AlgorithmECP256R1:  ecClient,
		security.AlgorithmMLKEM1024: mlkemClientKeyPEM(t, testOIDMLKEM1024, dk.EncapsulationKey().Bytes()),
	}
	for _, allowed := range [][]string{nil, {security.AlgorithmMLKEM1024}, {security.AlgorithmRSA2048}, {security.AlgorithmECP256R1, security.AlgorithmMLKEM1024}} {
		for alg, key := range clients {
			t.Run(alg+" key", func(t *testing.T) {
				p := takedownKAS(t)
				p.AllowedAlgorithms = allowed
				body, err := protojson.Marshal(&kaspb.UnsignedRewrapRequest{
					ClientPublicKey: key,
					Requests:        []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{releasableRequest(t, "p1", "kao-1")},
				})
				require.NoError(t, err)
				tok := jwt.New()
				require.NoError(t, tok.Set("requestBody", string(body)))
				srt, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, entityPrivateKey(t)))
				require.NoError(t, err)

				got, _, err := p.extractSRTBody(t.Context(), http.Header{}, &kaspb.RewrapRequest{SignedRequestToken: string(srt)})
				if allowed == nil || slices.Contains(allowed, alg) {
					require.NoError(t, err)
					assert.Equal(t, key, got.GetClientPublicKey())
					return
				}
				require.Error(t, err)
				assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
				assert.ErrorContains(t, err, errWordAlgorithmNotAllowed)
			})
		}
	}
}

// The whole request is answered before any key is unwrapped.
func TestAllowedAlgorithms_ClientSessionKeyBeforeUnwrap(t *testing.T) {
	p, km, _ := releasingProvider(t)
	p.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024}
	_, err := rewrapV1(t, p, v1SRT(t, releasableRequest(t, "x", "kao-0")))
	require.ErrorContains(t, err, errWordAlgorithmNotAllowed)
	assert.Zero(t, km.decrypts.Load())
}

func TestAllowedAlgorithms_KeyAccessObject(t *testing.T) {
	client := func(t *testing.T) string {
		t.Helper()
		_, dk := newMLKEMProvider(t, true)
		return mlkemClientKeyPEM(t, testOIDMLKEM1024, dk.EncapsulationKey().Bytes())
	}(t)
	rsaKAS := func(t *testing.T) (*Provider, *kaspb.UnsignedRewrapRequest_WithPolicyRequest) {
		t.Helper()
		return takedownKAS(t), requestWithBody(t, policyBytes(t, attrPolicy()), "policy", "kao")
	}
	for _, tc := range []struct {
		alg string
		kas func(t *testing.T) (*Provider, *kaspb.UnsignedRewrapRequest_WithPolicyRequest)
	}{
		{security.AlgorithmRSA2048, rsaKAS},
		{security.AlgorithmECP256R1, func(t *testing.T) (*Provider, *kaspb.UnsignedRewrapRequest_WithPolicyRequest) {
			t.Helper()
			p, public := newECProvider(t)
			return p, ecRewrapRequest(t, attrPolicy(), public)
		}},
		{security.AlgorithmMLKEM1024, func(t *testing.T) (*Provider, *kaspb.UnsignedRewrapRequest_WithPolicyRequest) {
			t.Helper()
			p, dk := newMLKEMProvider(t, true)
			p.SDK = &otdf.SDK{AuthorizationV2: &permittingAuthz{}}
			return p, mlkemRewrapRequestWith(t, attrPolicy(), dk.EncapsulationKey(), "mlkem1")
		}},
	} {
		for _, allowed := range append([]string{""}, everyAlgorithm...) {
			t.Run(tc.alg+" object, allowed "+allowed, func(t *testing.T) {
				p, req := tc.kas(t)
				p.Preview.MLKEMTDFEnabled = true
				if allowed != "" {
					p.AllowedAlgorithms = []string{allowed}
				}
				_, results := rewrapWithClientKey(t, p, client, req)
				if allowed == "" || allowed == tc.alg {
					assertReleased(t, results, "policy", 1)
					return
				}
				assertRefused(t, results, "policy", 1, connect.CodeInvalidArgument, errWordAlgorithmNotAllowed)
			})
		}
	}
	t.Run("without a kid", func(t *testing.T) {
		p, req := rsaKAS(t)
		p.Preview.MLKEMTDFEnabled = true
		p.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024}
		req.GetKeyAccessObjects()[0].GetKeyAccessObject().Kid = ""
		_, results := rewrapWithClientKey(t, p, client, req)
		assertRefused(t, results, "policy", 1, connect.CodeInvalidArgument, errWordAlgorithmNotAllowed)
	})
}

// A refused object leaves the others alone, in its own policy and in others.
func TestAllowedAlgorithms_MixedKeyAccessObjects(t *testing.T) {
	p, dk := newMLKEMProvider(t, true)
	p.SDK = &otdf.SDK{AuthorizationV2: &permittingAuthz{}}
	p.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024}
	mixed := mlkemRewrapRequestWith(t, attrPolicy(), dk.EncapsulationKey(), "mlkem1")
	for id, keyType := range map[string]string{"rsa": "wrapped", "ec": "ec-wrapped", "none": "", "unknown": "x"} {
		kao := requestWithBody(t, policyBytes(t, attrPolicy()), "x", id).GetKeyAccessObjects()[0]
		kao.KeyAccessObject.KeyType = keyType
		mixed.KeyAccessObjects = append(mixed.KeyAccessObjects, kao)
	}
	other := requestWithBody(t, policyBytes(t, attrPolicy()), "other", "kao-o")
	client := mlkemClientKeyPEM(t, testOIDMLKEM1024, dk.EncapsulationKey().Bytes())

	_, results := rewrapWithClientKey(t, p, client, mixed, other)
	require.Len(t, results["policy"], 5)
	require.NoError(t, results["policy"]["kao"].Error)
	assert.NotEmpty(t, results["policy"]["kao"].Encapped)
	for id, word := range map[string]string{
		"rsa": errWordAlgorithmNotAllowed, "ec": errWordAlgorithmNotAllowed,
		"none": "unsupported key type", "unknown": "unsupported key type",
	} {
		require.ErrorContains(t, results["policy"][id].Error, word, id)
		assert.Empty(t, results["policy"][id].Encapped, id)
	}
	assertRefused(t, results, "other", 1, connect.CodeInvalidArgument, errWordAlgorithmNotAllowed)
}

func TestAllowedAlgorithms_PublicKey(t *testing.T) {
	ask := func(p *Provider, algorithm string) (string, error) {
		resp, err := p.PublicKey(t.Context(), connect.NewRequest(&kaspb.PublicKeyRequest{Algorithm: algorithm}))
		if err != nil {
			return "", err
		}
		return resp.Msg.GetKid(), nil
	}
	served, _, _ := releasingProvider(t)
	served.Tracer = noop.NewTracerProvider().Tracer("")
	served.Keyring = []CurrentKeyFor{{Algorithm: security.AlgorithmRSA2048, KID: kasTestKID}}
	kid, err := ask(served, "")
	require.NoError(t, err)
	assert.Equal(t, kasTestKID, kid, "unset, the default is rsa:2048")

	p, _ := newMLKEMProvider(t, true)
	_, err = ask(p, "")
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err), "unset, the default is rsa:2048, which this KAS doesn't have")

	// The first allowed algorithm answers a request that names none.
	p.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024, security.AlgorithmRSA2048}
	kid, err = ask(p, "")
	require.NoError(t, err)
	assert.Equal(t, "mlkem1", kid)

	p.AllowedAlgorithms = []string{security.AlgorithmRSA2048}
	_, err = ask(p, security.AlgorithmMLKEM1024)
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(err))
	require.ErrorContains(t, err, errWordAlgorithmNotAllowed)

	legacy := func(p *Provider, algorithm string) error {
		_, err := p.LegacyPublicKey(t.Context(), connect.NewRequest(&kaspb.LegacyPublicKeyRequest{Algorithm: algorithm}))
		return err
	}
	rsaKAS, _, _ := releasingProvider(t)
	rsaKAS.Keyring = []CurrentKeyFor{{Algorithm: security.AlgorithmRSA2048, KID: kasTestKID}}
	require.NoError(t, legacy(rsaKAS, ""))
	rsaKAS.AllowedAlgorithms = []string{security.AlgorithmRSA2048}
	require.NoError(t, legacy(rsaKAS, ""))
	// It has no ML-KEM key to serve, by default or by name.
	rsaKAS.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024}
	for _, algorithm := range everyAlgorithm {
		assert.Equal(t, connect.CodeNotFound, connect.CodeOf(legacy(rsaKAS, algorithm)), algorithm)
	}
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(legacy(rsaKAS, "")))
	// The first entry decides, though rsa:2048 is allowed and served by name.
	rsaKAS.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024, security.AlgorithmRSA2048}
	assert.Equal(t, connect.CodeNotFound, connect.CodeOf(legacy(rsaKAS, "")))
	require.NoError(t, legacy(rsaKAS, security.AlgorithmRSA2048))

	ecKAS, ecPublic := newECProvider(t)
	ecKAS.Keyring = []CurrentKeyFor{{Algorithm: security.AlgorithmECP256R1, KID: "ec1"}}
	ecKAS.AllowedAlgorithms = []string{security.AlgorithmECP256R1}
	resp, err := ecKAS.LegacyPublicKey(t.Context(), connect.NewRequest(&kaspb.LegacyPublicKeyRequest{}))
	require.NoError(t, err)
	assert.Equal(t, ecPublic, resp.Msg.GetValue())
}

// The log names the list whenever it applies, and says when it goes.
func TestApplyConfig_LogsAllowedAlgorithms(t *testing.T) {
	log, buf := newBufferLogger()
	p := &Provider{Logger: log}
	for _, step := range []struct {
		allowed    []string
		level, msg string
	}{
		{nil, "", ""},
		{[]string{security.AlgorithmMLKEM1024}, "INFO", "key algorithms are limited"},
		{[]string{security.AlgorithmMLKEM1024, security.AlgorithmRSA2048}, "INFO", "key algorithms are limited"},
		{nil, "WARN", "key algorithms are no longer limited"},
		{nil, "", ""},
	} {
		buf.Reset()
		p.ApplyConfig(KASConfig{AllowedAlgorithms: step.allowed}, nil)
		if step.msg == "" {
			assert.Empty(t, buf.String())
			continue
		}
		rec := extractLastLogRecord(t, buf)
		assert.Equal(t, step.msg, rec["msg"])
		assert.Equal(t, step.level, rec["level"])
		if step.allowed != nil {
			assert.Len(t, rec["allowed_algorithms"], len(step.allowed))
		}
	}
}

// A request in progress keeps the configuration it started with and doesn't
// hold up a change, nor the requests after it.
func TestApplyConfig_BesideARequestInProgress(t *testing.T) {
	p, _ := newMLKEMProvider(t, true)
	p.AllowedAlgorithms = []string{security.AlgorithmMLKEM1024}
	inProgress := p.forRequest()

	changed := p.KASConfig
	changed.AllowedAlgorithms = nil
	p.ApplyConfig(changed, nil)

	assert.Equal(t, []string{security.AlgorithmMLKEM1024}, inProgress.AllowedAlgorithms)
	assert.Nil(t, p.forRequest().AllowedAlgorithms)
}

// forRequest must carry every field of the provider but the lock.
func TestForRequest_CopiesEveryField(t *testing.T) {
	p := &Provider{
		AccessServiceServer: kaspb.UnimplementedAccessServiceServer{},
		SDK:                 &otdf.SDK{},
		AttributeSvc:        &url.URL{},
		KeyDelegator:        &trust.DelegatingKeyService{},
		CryptoProvider:      &security.StandardCrypto{},
		Logger:              logger.CreateTestLogger(),
		Config:              &config.ServiceConfig{},
		KASConfig:           KASConfig{RootKey: "x"},
		securityConfig:      &config.SecurityConfig{},
		securitySource:      &config.SecurityConfig{},
		Tracer:              noop.NewTracerProvider().Tracer(""),
		RewrapChecks:        []RewrapCheck{nil},
		takedowns:           &TakedownList{},
	}
	got, want := reflect.ValueOf(p.forRequest()).Elem(), reflect.ValueOf(p).Elem()
	for i := range want.NumField() {
		name := want.Type().Field(i).Name
		if name == "configMu" {
			continue
		}
		assert.False(t, want.Field(i).IsZero(), "%s is not set by this test", name)
		assert.False(t, got.Field(i).IsZero(), "%s is not copied", name)
	}
}

// Requests run while the configuration file is loaded again and again, as the
// file watch does it. Meaningful with -race.
func TestApplyConfig_DuringRequests(t *testing.T) {
	p := takedownKAS(t)
	path := filepath.Join(t.TempDir(), "opentdf.yaml")
	require.NoError(t, os.WriteFile(path, []byte("services:\n  kas:\n    root_key: x\nsecurity:\n  unsafe:\n    clock_skew: 30s\n"), 0o600))
	legacy, err := config.NewLegacyLoader("test", path)
	require.NoError(t, err)
	defaults, err := config.NewDefaultSettingsLoader()
	require.NoError(t, err)
	cfg, err := config.Load(t.Context(), legacy, defaults)
	require.NoError(t, err)
	p.ApplyConfig(p.KASConfig, &cfg.Security)
	require.Equal(t, 30*time.Second, p.forRequest().acceptableSkew())

	srt := v1SRT(t, requestWithBody(t, policyBytes(t, attrPolicy()), "x", "kao-0"))
	bearer := jwt.New()
	require.NoError(t, bearer.Set(jwt.SubjectKey, "user-1"))
	ctx := ctxAuth.ContextWithAuthNInfo(t.Context(), nil, bearer, "raw-bearer")
	rewrap := audit.ContextServerInterceptor(p.Logger.Logger)(func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		return p.Rewrap(ctx, connect.NewRequest(&kaspb.RewrapRequest{SignedRequestToken: srt}))
	})
	stop := make(chan struct{})
	var wg sync.WaitGroup
	for _, call := range []func(){
		func() {
			_, err := rewrap(ctx, connect.NewRequest(&kaspb.RewrapRequest{}))
			assert.NoError(t, err)
		},
		func() { _, _ = p.PublicKey(ctx, connect.NewRequest(&kaspb.PublicKeyRequest{})) },
		func() { _, _ = p.LegacyPublicKey(ctx, connect.NewRequest(&kaspb.LegacyPublicKeyRequest{})) },
	} {
		// Several of each, and no log line from ApplyConfig: the logger's lock
		// would put the calls in order and hide a race.
		for range 3 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
						call()
					}
				}
			}()
		}
	}
	var reloadErr error
	for i := 0; i < 40 && reloadErr == nil; i++ {
		reloadErr = cfg.Reload(t.Context())
		p.ApplyConfig(KASConfig{}, p.SecurityConfig())
	}
	close(stop)
	wg.Wait()
	require.NoError(t, reloadErr)
}

// A reload rewrites the caller's security configuration in place. The change
// applies with the next ApplyConfig, not before.
func TestApplyConfig_SecurityConfigSource(t *testing.T) {
	source := &config.SecurityConfig{}
	p := &Provider{}
	p.ApplyConfig(KASConfig{}, source)
	source.Unsafe.ClockSkew = 90 * time.Second
	assert.Equal(t, config.DefaultUnsafeClockSkew, p.forRequest().acceptableSkew())
	p.ApplyConfig(KASConfig{}, p.SecurityConfig())
	assert.Equal(t, 90*time.Second, p.forRequest().acceptableSkew())
}

// handlerFunc is a log handler that runs a function for each record.
type handlerFunc func()

func (handlerFunc) Enabled(context.Context, slog.Level) bool    { return true }
func (h handlerFunc) Handle(context.Context, slog.Record) error { h(); return nil }
func (h handlerFunc) WithAttrs([]slog.Attr) slog.Handler        { return h }
func (h handlerFunc) WithGroup(string) slog.Handler             { return h }

// A slow log handler holds up no request: ApplyConfig logs without the lock.
func TestApplyConfig_LogsWithoutTheLock(t *testing.T) {
	p := &Provider{}
	records := 0
	p.Logger = &logger.Logger{Logger: slog.New(handlerFunc(func() {
		records++
		_ = p.forRequest()
	}))}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.ApplyConfig(KASConfig{AllowedAlgorithms: everyAlgorithm, RequireDataAttributes: true}, nil)
	}()
	select {
	case <-done:
		assert.Equal(t, 2, records)
	case <-time.After(5 * time.Second):
		t.Fatal("a request waited for ApplyConfig to log")
	}
}
