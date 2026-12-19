package composite

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	patreon "github.com/opentdf/platform/service/entityresolution/patreon/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// identityClaims is an identity-claims source of the creator definition
// that asks looker, as Register builds one.
func identityClaims(looker identityentities.Looker) (*identitySource, *bytes.Buffer) {
	log, buf := debugLogger()
	inner := newTokenClaimsSource("arkavo_entitlements", []string{creatorDef})
	return newIdentitySource(inner, looker, "identity-core", typeIdentityClaims, true, log), buf
}

func entitled(account string, fqns ...any) map[string]any {
	return map[string]any{"arkavo_account_id": account, "arkavo_entitlements": fqns}
}

// A person's entitlements are identity's, whatever the token says.
func TestIdentityClaims_PersonIsReadFromIdentity(t *testing.T) {
	looker := &fakeLooker{answer: identityentities.Answer{Claims: entitled(identityAccount, publishValue), FetchedAt: time.Now()}}
	src, _ := identityClaims(looker)

	// The token carries no entitlement at all: only identity knows.
	res, err := src.Resolve(t.Context(), personSubject(map[string]any{"arkavo_account_id": identityAccount}), source.Query{})
	require.NoError(t, err)
	assert.Equal(t, []string{publishValue}, resolvedFQNs(t, res))

	// The token still says publish; identity no longer does.
	looker.answer = identityentities.Answer{Claims: entitled(identityAccount), FetchedAt: time.Now()}
	res, err = src.Resolve(t.Context(), personSubject(entitled(identityAccount, publishValue)), source.Query{})
	require.NoError(t, err)
	assert.Empty(t, res.Grants)
	assert.Equal(t, 2, looker.count())
}

// An agent's arkavo_account_id is its owner's. Identity is never asked by
// it: that would hand the agent its owner's entitlements. An agent, a device
// and a service client keep what their own token carries.
func TestIdentityClaims_OnlyPersonsAreAsked(t *testing.T) {
	// Identity would say the owner may publish.
	looker := &fakeLooker{answer: identityentities.Answer{Claims: entitled(identityAccount, publishValue), FetchedAt: time.Now()}}
	src, _ := identityClaims(looker)
	delegated := creatorDef + "/value/delegated"
	for name, subj := range map[string]source.Subject{
		"agent with a delegated value": {Kind: source.KindAgent, AccountID: identityAccount, Claims: entitled(identityAccount, delegated)},
		"device":                       {Kind: source.KindDevice, AccountID: identityAccount, Claims: entitled(identityAccount, delegated)},
		"service client":               {Kind: source.KindPerson, AccountID: "client:catalog-node", Claims: entitled("client:catalog-node", delegated)},
	} {
		res, err := src.Resolve(t.Context(), subj, source.Query{})
		require.NoError(t, err, name)
		assert.Equal(t, []string{delegated}, resolvedFQNs(t, res), name)
	}
	res, err := src.Resolve(t.Context(), source.Subject{Kind: source.KindAgent, AccountID: identityAccount, Claims: entitled(identityAccount)}, source.Query{})
	require.NoError(t, err)
	assert.Empty(t, res.Grants, "an agent with no delegated value gets none of its owner's")
	assert.Zero(t, looker.count())
}

// The token is not a fallback: a person identity cannot answer for gets
// nothing, though the token says publish.
func TestIdentityClaims_FailureGrantsNothing(t *testing.T) {
	for name, lookupErr := range map[string]error{
		"outage":           &identityentities.Error{Reason: identityentities.ReasonUnavailable},
		"misconfiguration": &identityentities.Error{Reason: identityentities.ReasonForbidden},
	} {
		src, buf := identityClaims(&fakeLooker{err: lookupErr})
		res, err := src.Resolve(t.Context(), personSubject(entitled(identityAccount, publishValue)), source.Query{})
		require.NoError(t, err, name)
		assert.Equal(t, source.OutcomeUnavailable, res.Outcome, name)
		assert.Empty(t, res.Grants, name)
		assert.Contains(t, buf.String(), `"source_id":"identity-core","source_type":"identity-claims"`, name)
	}
}

// What a source may do does not depend on where its claims come from: an
// identity-claims source has the capability of the token-claims source it
// replaces, and like it never grants a subject's own value.
func TestIdentityClaims_CapabilityIsTokenClaims(t *testing.T) {
	sc := validConfig().Sources[1]
	require.Equal(t, typeTokenClaims, sc.Type)
	sc.PEPAssertable = true
	sc.Subjects = []source.Kind{source.KindPerson}
	fromToken := newCapability(sc)
	sc.Type = typeIdentityClaims
	assert.Equal(t, fromToken, newCapability(sc))
	assert.False(t, newCapability(sc).ownValue)
}

// identityClaimsConfig is identityConfig with identity-core reading identity
// too, on the Patreon source's deadline.
func identityClaimsConfig() Config {
	cfg := identityConfig()
	cfg.Sources[1].Type = typeIdentityClaims
	cfg.Sources[1].Deadline = cfg.Sources[0].Deadline
	return cfg
}

func TestValidate_IdentityClaims(t *testing.T) {
	require.NoError(t, identityClaimsConfig().Validate())
	// A token-claims source reads the token, asks nobody and needs no client.
	plain := validConfig()
	require.NoError(t, plain.Validate())
	assert.False(t, plain.Sources[1].readsIdentity())

	tests := []struct {
		name   string
		mutate func(*Config)
		want   []string
	}{
		{"no identity_entities", func(c *Config) {
			c.Sources = c.Sources[1:]
			c.IdentityEntities = identityentities.Config{}
		}, []string{"identity-core", "identity-claims", "identity_entities"}},
		// One would wait for a slow lookup and the other give up: the
		// campaign to read without the entitlement to publish.
		{"another deadline than the patreon source", func(c *Config) { c.Sources[1].Deadline = 0 }, []string{"patreon", "identity-core", "same deadline"}},
		{"no claim", func(c *Config) { delete(c.Sources[1].Options, optionClaim) }, []string{"identity-claims", "claim"}},
		// There is no mode to choose, and no option but the claim.
		{"serve is not an option", func(c *Config) { c.Sources[1].Options["serve"] = "identity" }, []string{"identity-core", "serve"}},
		// What holds for a token-claims source holds for this one.
		{"reserved properties_key", func(c *Config) { c.Sources[1].PropertiesKey = "arkavo_device" }, []string{"identity-core", "reserved"}},
		{"unknown issuer", func(c *Config) { c.Sources[1].Issuer = "https://elsewhere.example.com" }, []string{"identity-core", "issuer"}},
		{"a definition another source owns", func(c *Config) { c.Sources[1].Grants = []string{campaignDef} }, []string{"one source owns a definition"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg := identityClaimsConfig()
			tc.mutate(&cfg)
			err := cfg.Validate()
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

// fakeIdentity is identity's token endpoint and GET /entities, answering
// with claims per account; down makes every lookup a 503.
type fakeIdentity struct {
	claims map[string]map[string]any
	down   atomic.Bool
}

func (f *fakeIdentity) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth/token" {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "expires_in": 3600})
		return
	}
	if f.down.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"market_unavailable"}`))
		return
	}
	account := strings.TrimPrefix(r.URL.Path, "/entities/arkavo:")
	claims, known := f.claims[account]
	if !known {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Entity not found"))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id": "arkavo:" + account, "claims": claims})
}

// TestThinToken_ThroughTheV2PDP is the end state of authnz-rs#204: a person
// token that says who is calling and carries no entitlement. With the
// Patreon source and identity-core both reading identity, a paid creator
// reads and publishes under their own campaign, a campaign owner who has
// not paid reads only, and an account identity cannot answer for gets
// nothing, on the KAS route and the catalog route alike.
func TestThinToken_ThroughTheV2PDP(t *testing.T) {
	const (
		paid   = "00000000-0000-0000-0000-0000000000a1"
		unpaid = "00000000-0000-0000-0000-0000000000a2"
		cold   = "00000000-0000-0000-0000-0000000000a3"
	)
	owner := func(account string, entitlements ...any) map[string]any {
		return map[string]any{
			"sub": "arkavo:" + account, "arkavo_account_id": account,
			"arkavo_patreon":      map[string]any{"role": "creator", "campaign_id": "13167240", "memberships": []any{}},
			"arkavo_entitlements": entitlements,
		}
	}
	identity := &fakeIdentity{claims: map[string]map[string]any{
		paid:   owner(paid, creatorCampaign, publishValue),
		unpaid: owner(unpaid, creatorCampaign),
		cold:   owner(cold, creatorCampaign, publishValue),
	}}
	srv := httptest.NewServer(identity)
	t.Cleanup(srv.Close)
	client, err := identityentities.New(identityentities.Config{URL: srv.URL, ClientID: "opentdf-platform", ClientSecret: "s3cret"})
	require.NoError(t, err)

	deadline := 2 * time.Second
	patreonCfg := SourceConfig{
		ID: "patreon", Type: typePatreonIdentity, Issuer: testIssuer,
		Grants: []string{campaignDef, tierDef}, Actions: []string{"read", "publish"},
		PEPAssertable: true, PropertiesKey: "patreon", Deadline: deadline,
	}
	coreCfg := SourceConfig{
		ID: "identity-core", Type: typeIdentityClaims, Issuer: testIssuer,
		Grants: []string{creatorDef}, Actions: []string{"publish"}, PEPAssertable: true, Deadline: deadline,
	}
	patreonSrc := sourceOf(patreonCfg, newIdentitySource(
		patreon.NewTokenSource(patreon.SourceConfig{PublishOwnCampaign: true}), client, patreonCfg.ID, patreonCfg.Type, false, testLogger(t)))
	patreonSrc.deadline = deadline
	coreSrc := sourceOf(coreCfg, newIdentitySource(
		newTokenClaimsSource("arkavo_entitlements", coreCfg.Grants), client, coreCfg.ID, coreCfg.Type, true, testLogger(t)))
	coreSrc.deadline = deadline
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{coreSrc, patreonSrc}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)

	decide := func(t *testing.T, account, action string) bool {
		t.Helper()
		thin := map[string]any{"iss": testIssuer, "sub": "arkavo:" + account, "arkavo_account_id": account}
		signed := map[string]any{"exp": time.Now().Add(time.Hour)}
		for k, v := range thin {
			signed[k] = v
		}
		viaToken := permittedTo(t, pdp, "arks-media", action, tokenIdentifier(signCWT(t, signed)), creatorCampaign)
		viaChain := permittedTo(t, pdp, testPEP, action, chainIdentifier(claimsEntity(t, "e0", thin)), creatorCampaign)
		require.Equal(t, viaToken, viaChain, "the KAS and catalog routes must agree")
		return viaToken
	}

	assert.True(t, decide(t, paid, "read"), "paid creator reads")
	assert.True(t, decide(t, paid, "publish"), "paid creator publishes")
	assert.True(t, decide(t, unpaid, "read"), "campaign owner reads")
	assert.False(t, decide(t, unpaid, "publish"), "owning a campaign is not paying")

	identity.down.Store(true)
	assert.False(t, decide(t, cold, "read"), "identity down and nothing cached: nothing to read")
	assert.False(t, decide(t, cold, "publish"), "nor to publish")
	assert.True(t, decide(t, paid, "publish"), "the cached answer still decides")
}
