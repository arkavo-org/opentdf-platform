package composite

import (
	"testing"
	"time"

	patreon "github.com/opentdf/platform/service/entityresolution/patreon/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const ownCreatorValue = creatorSelfDef + "/value/" + creatorAccount

// catalogSources is production's catalog-publishing setup: the patreon
// source with publish_own_campaign and an own-account creator source.
func catalogSources() []configuredSource {
	p := SourceConfig{
		ID: "patreon", Type: typePatreonToken, Issuer: testIssuer,
		Grants:        []string{campaignDef, tierDef},
		Actions:       []string{"read", "publish"},
		PropertiesKey: "patreon", PEPAssertable: true,
	}
	c := SourceConfig{
		ID: "creator", Type: typeOwnAccount, Issuer: testIssuer,
		Grants:        []string{creatorSelfDef},
		Actions:       []string{"read", "publish"},
		Subjects:      []source.Kind{source.KindPerson},
		PEPAssertable: true,
	}
	return []configuredSource{
		identityCoreSource(),
		sourceOf(p, patreon.NewTokenSource(patreon.SourceConfig{PublishOwnCampaign: true})),
		sourceOf(c, newPurchaseSource(creatorSelfDef, nil)),
	}
}

func actionsFor(ev evidence, fqn string) []string {
	if g, ok := grantOf(ev, fqn); ok {
		return g.Actions
	}
	return nil
}

func TestCatalogPublish_CreatorAndCampaign(t *testing.T) {
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), catalogSources(), nil)
	ev := tokenEvidence(t, svc, signCWT(t, creatorClaims(time.Now().Add(time.Hour))))
	assert.ElementsMatch(t, []string{"read", "publish"}, actionsFor(ev, creatorCampaign))
	assert.ElementsMatch(t, []string{"read", "publish"}, actionsFor(ev, ownCreatorValue))
	assert.Equal(t, []string{"read"}, actionsFor(ev, creatorSupporter), "tiers stay read")
}

// Owning a Patreon campaign is not paying Arkavo: without the creator
// entitlement the own campaign and own creator value are read-only, on the
// token route and the PEP's claims chain alike.
func TestCatalogPublish_OwnCampaignNeedsPaidEntitlement(t *testing.T) {
	// identity-core pep_assertable, as production runs it.
	sources := append([]configuredSource{pepIdentityCore()}, catalogSources()[1:]...)
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), sources, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	unpaid := creatorClaims(time.Now().Add(time.Hour))
	unpaid["arkavo_entitlements"] = []any{creatorCampaign, creatorSupporter, creatorFree, creatorTier555, decryptValue}
	paid := creatorClaims(time.Now().Add(time.Hour))
	for name, tc := range map[string]struct {
		claims map[string]any
		want   bool
	}{"paid": {paid, true}, "unpaid": {unpaid, false}} {
		chain := map[string]any{}
		for k, v := range tc.claims {
			if k != "exp" {
				chain[k] = v
			}
		}
		for _, fqn := range []string{creatorCampaign, ownCreatorValue} {
			assert.Equal(t, tc.want, permittedTo(t, pdp, "arks-media", "publish", tokenIdentifier(signCWT(t, tc.claims)), fqn), name+" token "+fqn)
			assert.Equal(t, tc.want, permittedTo(t, pdp, testPEP, "publish", chainIdentifier(claimsEntity(t, "e0", chain)), fqn), name+" chain "+fqn)
		}
		assert.True(t, permittedTo(t, pdp, "arks-media", "read", tokenIdentifier(signCWT(t, tc.claims)), creatorCampaign), name+" still reads")
	}
}

func TestCatalogPublish_PatronGetsNoPublish(t *testing.T) {
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), catalogSources(), nil)
	claims := creatorClaims(time.Now().Add(time.Hour))
	claims["arkavo_patreon"] = map[string]any{"role": "patron", "memberships": []any{}}
	ev := tokenEvidence(t, svc, signCWT(t, claims))
	assert.Equal(t, []string{"read"}, actionsFor(ev, creatorCampaign))
}

func TestCatalogPublish_SuspensionStripsEveryPublish(t *testing.T) {
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), catalogSources(), nil)
	svc.publishing = fakePublishing{err: suspended()}
	ev := tokenEvidence(t, svc, signCWT(t, creatorClaims(time.Now().Add(time.Hour))))
	assert.Equal(t, []string{"read"}, actionsFor(ev, creatorCampaign))
	assert.Equal(t, []string{"read"}, actionsFor(ev, ownCreatorValue))
	assert.NotContains(t, grantFQNs(ev), publishValue)
}

func TestValidate_CatalogPublish(t *testing.T) {
	c := validConfig()
	c.Sources[0].Actions = []string{"read", "publish"}
	c.Sources[0].Options["publish_own_campaign"] = true
	c.Sources = append(c.Sources, SourceConfig{
		ID: "creator", Type: typeOwnAccount, Issuer: testIssuer,
		Grants: []string{creatorSelfDef}, Actions: []string{"read", "publish"},
	})
	require.NoError(t, c.Validate())

	c.Sources[0].Actions = nil
	require.ErrorContains(t, c.Validate(), "publish_own_campaign needs publish")

	for name, mutate := range map[string]func(*SourceConfig){
		"two definitions":     func(sc *SourceConfig) { sc.Grants = append(sc.Grants, "https://arkavo.net/attr/other") },
		"purchase definition": func(sc *SourceConfig) { sc.Grants = []string{purchaseDef} },
		"unknown action":      func(sc *SourceConfig) { sc.Actions = []string{"delete"} },
		"agent subjects":      func(sc *SourceConfig) { sc.Subjects = []source.Kind{source.KindAgent} },
		"an option":           func(sc *SourceConfig) { sc.Options = map[string]any{"claim": "x"} },
	} {
		t.Run(name, func(t *testing.T) {
			bad := validConfig()
			sc := SourceConfig{ID: "creator", Type: typeOwnAccount, Issuer: testIssuer, Grants: []string{creatorSelfDef}}
			mutate(&sc)
			bad.Sources = append(bad.Sources, sc)
			require.Error(t, bad.Validate())
		})
	}
}
