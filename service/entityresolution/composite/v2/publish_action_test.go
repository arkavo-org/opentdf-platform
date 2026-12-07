package composite

import (
	"testing"

	"github.com/opentdf/platform/service/entityresolution/source"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// actionDecision decides action on fqns for claims on both routes, with
// checker as arks, and returns the verdict and how often arks was asked.
func actionDecision(t *testing.T, checkErr error, action string, claims map[string]any, fqns ...string) (bool, int) {
	t.Helper()
	var calls int
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{pepPatreonSource(), pepIdentityCore(), officialSource()}, nil)
	svc.publishing = fakePublishing{err: checkErr, calls: &calls}
	pdp := pdpFor(t, svc, patreonPolicy)
	viaToken := permittedTo(t, pdp, "arks-media", action, tokenIdentifier(signCWT(t, claims)), fqns...)
	chain := map[string]any{}
	for k, v := range claims {
		if k != "exp" {
			chain[k] = v
		}
	}
	viaChain := permittedTo(t, pdp, testPEP, action, chainIdentifier(claimsEntity(t, "e0", chain)), fqns...)
	require.Equal(t, viaToken, viaChain, "the KAS and catalog routes must agree")
	return viaToken, calls
}

// A creator's read never asks arks, even of a value it may publish under,
// and even while suspended: a suspension withholds publishing only.
func TestPublishAction_ReadsNeverAskArks(t *testing.T) {
	official := accountClaims(officialAccount, publishValue)
	for name, err := range map[string]error{"not suspended": nil, "suspended": suspended()} {
		ok, calls := actionDecision(t, err, "read", official, officialValue)
		assert.True(t, ok, name)
		assert.Zero(t, calls, name)
	}
	ok, calls := actionDecision(t, nil, "read", official, creatorSelfDef+"/value/"+creatorAccount)
	assert.False(t, ok, "another creator's value")
	assert.Zero(t, calls)
}

// A publish still asks arks on each route, and a suspension still refuses it.
func TestPublishAction_PublishAsksArks(t *testing.T) {
	official := accountClaims(officialAccount, publishValue)
	ok, calls := actionDecision(t, nil, "publish", official, officialValue)
	assert.True(t, ok)
	assert.Equal(t, 2, calls, "once per route")

	ok, calls = actionDecision(t, suspended(), "publish", official, officialValue)
	assert.False(t, ok, "suspended")
	assert.Equal(t, 2, calls)

	ok, calls = actionDecision(t, nil, "PUBLISH", official, officialValue)
	assert.True(t, ok, "action names compare case-insensitively")
	assert.Equal(t, 2, calls)
}

// No action (an entitlements listing, or an older PDP) asks as before.
func TestPublishAction_UnknownActionAsks(t *testing.T) {
	var calls int
	svc := publishingService(t, fakePublishing{calls: &calls})
	ev := creatorEvidence(t, svc)
	assert.Equal(t, 1, calls)
	assert.NotEmpty(t, ev.Grants)
}

// A read's evidence carries no publish arks never cleared.
func TestPublishAction_ReadEvidenceCarriesNoPublish(t *testing.T) {
	svc := publishingService(t, fakePublishing{err: suspended()})
	grants := []sealedGrant{
		{FQN: creatorCampaign, Actions: []string{"publish", "read"}},
		{FQN: publishValue, Actions: []string{"read"}},
	}
	kept := svc.withholdSuspendedPublishing(t.Context(), source.Subject{Claims: map[string]any{"sub": creatorSub}}, grants, "read")
	require.Len(t, kept, 1)
	assert.Equal(t, creatorCampaign, kept[0].FQN)
	assert.Equal(t, []string{"read"}, kept[0].Actions)
}
