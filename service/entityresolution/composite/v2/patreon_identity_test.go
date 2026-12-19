package composite

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	patreon "github.com/opentdf/platform/service/entityresolution/patreon/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const identityAccount = "0715eaff-3d61-49e0-b553-c0cda78410b0"

// fakeLooker answers every lookup with answer or err, and counts lookups.
type fakeLooker struct {
	mu      sync.Mutex
	answer  identityentities.Answer
	err     error
	lookups []string
}

func (f *fakeLooker) Lookup(_ context.Context, accountID string) (identityentities.Answer, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lookups = append(f.lookups, accountID)
	return f.answer, f.err
}

func (f *fakeLooker) count() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.lookups)
}

// debugLogger logs everything, as JSON, into the buffer it returns.
func debugLogger() (*logger.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	return &logger.Logger{Logger: slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug}))}, buf
}

// patronOf is a patron's claims of campaign at tier, as identity mints them.
func patronOf(account, campaign, tier string) map[string]any {
	return map[string]any{
		"arkavo_account_id": account,
		"arkavo_patreon": map[string]any{"role": "consumer", "memberships": []any{map[string]any{
			"campaign_id": campaign, "patron_status": "active_patron", "tier_slugs": []any{tier},
		}}},
		"arkavo_entitlements": []any{
			patreonAttrNS + "campaign/value/" + campaign,
			patreonAttrNS + "campaign-tier/value/" + campaign + "_" + tier,
		},
	}
}

func personSubject(claims map[string]any) source.Subject {
	return source.Subject{Claims: claims, Kind: source.KindPerson, AccountID: identityAccount, Trust: source.TrustVerified}
}

func resolvedFQNs(t *testing.T, res source.Resolution) []string {
	t.Helper()
	out := make([]string, 0, len(res.Grants))
	for _, g := range res.Grants {
		out = append(out, g.FQN)
	}
	return out
}

func patreonIdentity(looker identityentities.Looker) (*identitySource, *bytes.Buffer) {
	log, buf := debugLogger()
	return newIdentitySource(patreon.NewTokenSource(patreon.SourceConfig{}), looker, "patreon", typePatreonIdentity, false, log), buf
}

func TestPatreonIdentity_GrantsFromIdentity(t *testing.T) {
	looker := &fakeLooker{answer: identityentities.Answer{Claims: patronOf(identityAccount, "13167240", "supporter"), FetchedAt: time.Now()}}
	src, _ := patreonIdentity(looker)

	// The token says the person backs another campaign; identity wins.
	res, err := src.Resolve(t.Context(), personSubject(patronOf(identityAccount, "7237273", "vip")), source.Query{})
	require.NoError(t, err)
	assert.Equal(t, source.OutcomeComplete, res.Outcome)
	assert.ElementsMatch(t, []string{
		patreonAttrNS + "campaign/value/13167240",
		patreonAttrNS + "campaign-tier/value/13167240_supporter",
	}, resolvedFQNs(t, res))
	assert.Equal(t, "active", res.Properties["status"], "the .patreon view comes from identity too")
	assert.Equal(t, []string{identityAccount}, looker.lookups)
}

func TestPatreonIdentity_FailureGrantsNothing(t *testing.T) {
	for name, err := range map[string]error{
		"outage":           &identityentities.Error{Reason: identityentities.ReasonPatreonUnavailable},
		"misconfiguration": &identityentities.Error{Reason: identityentities.ReasonForbidden},
	} {
		t.Run(name, func(t *testing.T) {
			src, buf := patreonIdentity(&fakeLooker{err: err})
			res, rErr := src.Resolve(t.Context(), personSubject(patronOf(identityAccount, "13167240", "supporter")), source.Query{})
			require.NoError(t, rErr)
			assert.Equal(t, source.OutcomeUnavailable, res.Outcome)
			assert.Empty(t, res.Grants, "the token's claims are not a fallback")
			if name == "misconfiguration" {
				assert.Contains(t, buf.String(), `"level":"WARN"`)
				assert.Contains(t, buf.String(), "ENTITY_CLIENT_IDS")
				assert.Contains(t, buf.String(), `"source_id":"patreon","source_type":"patreon-identity"`)
			}
		})
	}
}

func TestPatreonIdentity_UnknownAccount(t *testing.T) {
	src, _ := patreonIdentity(&fakeLooker{answer: identityentities.Answer{FetchedAt: time.Now()}})
	res, err := src.Resolve(t.Context(), personSubject(patronOf(identityAccount, "13167240", "supporter")), source.Query{})
	require.NoError(t, err)
	assert.Empty(t, res.Grants)
}

func TestPatreonIdentity_OnlyLooksUpPersons(t *testing.T) {
	looker := &fakeLooker{answer: identityentities.Answer{Claims: patronOf(identityAccount, "13167240", "supporter")}}
	src, _ := patreonIdentity(looker)
	for name, subj := range map[string]source.Subject{
		"agent":         {Kind: source.KindAgent, AccountID: identityAccount, Claims: map[string]any{}},
		"device":        {Kind: source.KindDevice, AccountID: identityAccount, Claims: map[string]any{}},
		"no account id": {Kind: source.KindPerson, Claims: map[string]any{}},
		// A service client's arkavo_account_id is not an account to ask about.
		"service client": {Kind: source.KindPerson, AccountID: "client:catalog-node", Claims: map[string]any{}},
		"not canonical":  {Kind: source.KindPerson, AccountID: strings.ToUpper(identityAccount), Claims: map[string]any{}},
	} {
		res, err := src.Resolve(t.Context(), subj, source.Query{})
		require.NoError(t, err, name)
		assert.Equal(t, source.OutcomeNotApplicable, res.Outcome, name)
	}
	assert.Zero(t, looker.count())
}

// A subject identity is not asked about gets what patreon-token gives a
// subject with no Patreon data: the free view under infer_unknown_as_free,
// and nothing its own token claims.
func TestPatreonIdentity_UnaskedSubjectIsUnknown(t *testing.T) {
	looker := &fakeLooker{}
	log, _ := debugLogger()
	src := newIdentitySource(patreon.NewTokenSource(patreon.SourceConfig{InferUnknownAsFree: true}), looker, "patreon", typePatreonIdentity, false, log)
	claims := patronOf(identityAccount, "13167240", "supporter")
	for name, subj := range map[string]source.Subject{
		"agent":          {Kind: source.KindAgent, AccountID: identityAccount, Claims: claims},
		"service client": {Kind: source.KindPerson, AccountID: "client:catalog-node", Claims: claims},
	} {
		res, err := src.Resolve(t.Context(), subj, source.Query{})
		require.NoError(t, err, name)
		assert.Equal(t, source.OutcomeComplete, res.Outcome, name)
		assert.Empty(t, res.Grants, name)
		assert.Equal(t, "free", res.Properties["tier_slug"], name)
	}
	assert.Zero(t, looker.count())
}

// Owning a Patreon campaign is not paying Arkavo: the own campaign is
// read-only without the creator entitlement, as under patreon-token. The
// token here carries both claims in full, and is not what decides.
func TestPatreonIdentity_OwnCampaignPublishNeedsPaidEntitlement(t *testing.T) {
	for name, paid := range map[string]bool{"paid": true, "unpaid": false} {
		claims := creatorClaims(time.Now().Add(time.Hour))
		want := []string{"read", "publish"}
		if !paid {
			claims["arkavo_entitlements"] = []any{creatorCampaign}
			want = []string{"read"}
		}
		fromIdentity := map[string]any{
			"arkavo_account_id":   creatorAccount,
			"arkavo_patreon":      claims["arkavo_patreon"],
			"arkavo_entitlements": claims["arkavo_entitlements"],
		}
		looker := &fakeLooker{answer: identityentities.Answer{Claims: fromIdentity, FetchedAt: time.Now()}}
		log, _ := debugLogger()
		sc := SourceConfig{
			ID: "patreon", Type: typePatreonIdentity, Issuer: testIssuer,
			Grants: []string{campaignDef, tierDef}, Actions: []string{"read", "publish"},
			PropertiesKey: "patreon",
		}
		src := newIdentitySource(patreon.NewTokenSource(patreon.SourceConfig{PublishOwnCampaign: true}), looker, sc.ID, sc.Type, false, log)
		svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{identityCoreSource(), sourceOf(sc, src)}, nil)
		ev := tokenEvidence(t, svc, signCWT(t, claims))
		assert.ElementsMatch(t, want, actionsFor(ev, creatorCampaign), name)
	}
}
