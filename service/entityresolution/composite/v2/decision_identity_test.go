package composite

import (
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

// fakeEntities is identity's token endpoint and GET /entities. Each account
// backs the campaigns in backs; down makes every lookup a 503
// patreon_unavailable.
type fakeEntities struct {
	backs map[string]string // account id -> campaign
	down  atomic.Bool
}

func (f *fakeEntities) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/oauth/token" {
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "expires_in": 3600})
		return
	}
	if r.Header.Get("X-Auth-Token") != "svc" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.down.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte(`{"error":"patreon_unavailable"}`))
		return
	}
	account := strings.TrimPrefix(r.URL.Path, "/entities/arkavo:")
	campaign, known := f.backs[account]
	if !known {
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("Entity not found"))
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"id": "arkavo:" + account, "claims": patronOf(account, campaign, "supporter")})
}

// TestPatreonIdentity_ThroughTheV2PDP decides campaign content from
// identity's answer, on the KAS route and the catalog route, and keeps
// deciding from the last answer while identity is down.
func TestPatreonIdentity_ThroughTheV2PDP(t *testing.T) {
	identity := &fakeEntities{backs: map[string]string{identityAccount: "13167240"}}
	srv := httptest.NewServer(identity)
	t.Cleanup(srv.Close)
	client, err := identityentities.New(identityentities.Config{
		URL: srv.URL, ClientID: "opentdf-platform", ClientSecret: "s3cret", CacheTTL: time.Millisecond,
	})
	require.NoError(t, err)

	sc := SourceConfig{
		ID: "patreon", Type: typePatreonIdentity, Issuer: testIssuer,
		Grants: []string{campaignDef, tierDef}, PEPAssertable: true, PropertiesKey: "patreon",
		Deadline: 2 * time.Second,
	}
	src := newIdentitySource(patreon.NewTokenSource(patreon.SourceConfig{InferUnknownAsFree: true}), client, sc.ID, sc.Type, false, testLogger(t))
	cs := sourceOf(sc, src)
	cs.deadline = sc.Deadline
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{cs}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	content := []string{creatorCampaign, creatorSupporter}

	// The token carries no Patreon data at all: only identity knows.
	claims := map[string]any{"iss": testIssuer, "sub": "arkavo:" + identityAccount, "arkavo_account_id": identityAccount}
	viaToken := func(t *testing.T) bool {
		t.Helper()
		signed := map[string]any{"exp": time.Now().Add(time.Hour)}
		for k, v := range claims {
			signed[k] = v
		}
		return permitted(t, pdp, "arks-media", tokenIdentifier(signCWT(t, signed)), content...)
	}
	viaCatalog := func(t *testing.T) bool {
		t.Helper()
		return permitted(t, pdp, testPEP, chainIdentifier(claimsEntity(t, "catalog-subject", claims)), content...)
	}

	t.Run("KAS route: identity's campaign is permitted", func(t *testing.T) {
		require.True(t, viaToken(t))
	})
	t.Run("catalog route: identity's campaign is permitted", func(t *testing.T) {
		require.True(t, viaCatalog(t))
	})
	t.Run("identity down: the last answer still decides", func(t *testing.T) {
		identity.down.Store(true)
		t.Cleanup(func() { identity.down.Store(false) })
		time.Sleep(5 * time.Millisecond) // past cache_ttl, so identity is asked
		require.True(t, viaToken(t))
		require.True(t, viaCatalog(t))
	})
	t.Run("an account identity does not know is denied", func(t *testing.T) {
		stranger := "00000000-0000-0000-0000-0000000000aa"
		signed := map[string]any{"iss": testIssuer, "sub": "arkavo:" + stranger, "arkavo_account_id": stranger, "exp": time.Now().Add(time.Hour)}
		require.False(t, permitted(t, pdp, "arks-media", tokenIdentifier(signCWT(t, signed)), content...))
	})
}

// identityCreatorAnswer is a GET /entities answer as identity writes it for
// a creator who also backs a campaign: the envelope of authnz-rs
// src/entities.rs and the arkavo_patreon keys its cwt::patreon_to_json
// emits, optional ones and integers included (authnz-rs main, 75c11da9).
// Nothing compares the token with identity before a cutover, so this fixture
// is what holds the source to identity's shape.
const identityCreatorAnswer = `{
  "id": "arkavo:0715eaff-3d61-49e0-b553-c0cda78410b0",
  "category": "subject",
  "npe_type": null,
  "claims": {
    "sub": "arkavo:0715eaff-3d61-49e0-b553-c0cda78410b0",
    "arkavo_account_id": "0715eaff-3d61-49e0-b553-c0cda78410b0",
    "username": "creator",
    "did": "did:key:z6MkexampleCreator",
    "arkavo_roles": ["user"],
    "arkavo_entitlements": [
      "https://patreon.arkavo.com/attr/campaign/value/111",
      "https://patreon.arkavo.com/attr/campaign/value/222",
      "https://patreon.arkavo.com/attr/campaign-tier/value/222_gold",
      "https://patreon.arkavo.com/attr/arkavo-creator/value/publish"
    ],
    "arkavo_patreon": {
      "role": "creator",
      "patreon_user_id": "patreon-user-7",
      "campaign_id": "111",
      "memberships": [
        {"campaign_id": "222", "patron_status": "active_patron", "tier_ids": ["9"],
         "tier_slugs": ["gold"], "campaign_name": "Campaign 222", "creator_sub": "arkavo:5b0c0c0e-2f0e-4f6e-9a57-0d3f3f0f8a11"},
        {"campaign_id": "333", "tier_ids": []}
      ],
      "owned_campaign": {"id": "111", "name": "Campaign 111", "tiers": [
        {"id": "5", "title": "Supporter", "amount_cents": 500, "published": true},
        {"id": "6"}
      ]},
      "verified_at": 1700000000,
      "cache_expires_at": 1700000300
    }
  }
}`

// The real client and the Patreon source read identity's own answer: the
// grants, the creator's own campaign to publish under, and the .patreon
// view.
func TestPatreonIdentity_ReadsIdentitysOwnAnswer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "svc", "expires_in": 3600})
			return
		}
		_, _ = w.Write([]byte(identityCreatorAnswer))
	}))
	t.Cleanup(srv.Close)
	client, err := identityentities.New(identityentities.Config{URL: srv.URL, ClientID: "opentdf-platform", ClientSecret: "s3cret"})
	require.NoError(t, err)
	src := newIdentitySource(patreon.NewTokenSource(patreon.SourceConfig{PublishOwnCampaign: true}), client, "patreon", typePatreonIdentity, false, testLogger(t))

	res, err := src.Resolve(t.Context(), personSubject(map[string]any{}), source.Query{})
	require.NoError(t, err)
	require.Equal(t, source.OutcomeComplete, res.Outcome)
	actions := map[string][]string{}
	for _, g := range res.Grants {
		actions[g.FQN] = append(actions[g.FQN], g.Actions...)
	}
	assert.Equal(t, map[string][]string{
		patreonAttrNS + "campaign/value/111":           {"read", "publish"}, // the creator's own
		patreonAttrNS + "campaign/value/222":           {"read"},
		patreonAttrNS + "campaign-tier/value/222_gold": {"read"},
	}, actions, "the creator entitlement is another source's")
	assert.Equal(t, "active", res.Properties["status"])
	assert.Equal(t, "gold", res.Properties["tier_slug"])
	assert.Equal(t, "patreon-user-7", res.Properties["user_id"])
	assert.Equal(t, []any{"222"}, res.Properties["campaign_ids"])
}
