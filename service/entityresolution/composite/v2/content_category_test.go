package composite

import (
	"testing"

	"github.com/opentdf/platform/service/internal/denyreason"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	categoryDef      = "https://arkavo.net/attr/content-category"
	categoryNone     = categoryDef + "/value/none"
	categoryNudity   = categoryDef + "/value/nudity"
	categoryViolence = categoryDef + "/value/violence"
)

// categorySource is the content-category source (opentdf-platform#58): a
// read-only fixed source. Production grants every value; values narrows it,
// as an age rule later would.
func categorySource(values ...string) configuredSource {
	sc := SourceConfig{
		ID: "content-category", Type: typeFixed, Issuer: testIssuer,
		Grants: []string{categoryDef}, PEPAssertable: true,
	}
	return sourceOf(sc, newFixedSource(categoryDef, fixedOptions{Values: values}))
}

// categoryDecision decides a read of fqns on both routes, which must agree.
func categoryDecision(t *testing.T, values []string, claims map[string]any, fqns ...string) decided {
	t.Helper()
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{pepPatreonSource(), officialSource(), categorySource(values...)}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	viaToken := decide(t, pdp, "arks-media", tokenIdentifier(signCWT(t, claims)), fqns...)
	chain := map[string]any{}
	for k, v := range claims {
		if k != "exp" {
			chain[k] = v
		}
	}
	viaChain := decide(t, pdp, testPEP, chainIdentifier(claimsEntity(t, "e0", chain)), fqns...)
	require.Equal(t, viaToken, viaChain, "the KAS and catalog routes must agree")
	return viaToken
}

var allCategories = []string{"none", "nudity", "violence"}

// Every person reads every category today, ANDed with the recording's
// audience (here the official account's value).
func TestContentCategory_EveryPersonReadsEveryCategory(t *testing.T) {
	viewer := accountClaims(viewerAccount)
	permit := decided{Permit: true}
	assert.Equal(t, permit, categoryDecision(t, allCategories, viewer, officialValue, categoryNone), "clean")
	assert.Equal(t, permit, categoryDecision(t, allCategories, viewer, officialValue, categoryNudity), "nudity")
	assert.Equal(t, permit, categoryDecision(t, allCategories, viewer, officialValue, categoryNudity, categoryViolence), "both")
}

// Categories never open content by themselves: the audience still decides.
func TestContentCategory_NeverGrantsAccessAlone(t *testing.T) {
	other := creatorSelfDef + "/value/" + creatorAccount
	got := categoryDecision(t, allCategories, accountClaims(viewerAccount), other, categoryNone)
	assert.False(t, got.Permit)
}

// Narrowed to none (an age rule granting the rest elsewhere), ALL_OF refuses
// a recording carrying a category the person does not hold, with reason
// denied: no category reason exists yet.
func TestContentCategory_NarrowedRefusesUnheldCategory(t *testing.T) {
	viewer := accountClaims(viewerAccount)
	assert.Equal(t, decided{Permit: true}, categoryDecision(t, []string{"none"}, viewer, officialValue, categoryNone))
	assert.Equal(t, decided{Reason: denyreason.Denied},
		categoryDecision(t, []string{"none", "nudity"}, viewer, officialValue, categoryNudity, categoryViolence),
		"holds nudity, not violence")
}

// No account, no categories: an agent-like or claim-less subject reads none.
func TestContentCategory_NoAccountNoGrant(t *testing.T) {
	claims := accountClaims(viewerAccount)
	delete(claims, "arkavo_account_id")
	assert.False(t, categoryDecision(t, allCategories, claims, categoryNone).Permit)
}
