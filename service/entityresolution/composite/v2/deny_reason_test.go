package composite

import (
	"errors"
	"testing"
	"time"

	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	"github.com/opentdf/platform/protocol/go/policy"
	access "github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/opentdf/platform/service/internal/denyreason"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// decided is one resource's decision as a PEP reads it.
type decided struct {
	Permit bool
	Reason string
}

// decide asks pdp for a read of fqns as one resource, from a caller with
// clientID, and returns the decision with its reason, which a PEP is only
// given on a deny.
func decide(t *testing.T, pdp *access.JustInTimePDP, clientID string, id *authzV2.EntityIdentifier, fqns ...string) decided {
	t.Helper()
	ctx := callerContext(audit.ContextWithActorID(t.Context(), clientID), clientID)
	decision, err := pdp.GetDecision(ctx, id, &policy.Action{Name: "read"}, resourceOf(fqns...), nil, nil)
	require.NoError(t, err)
	require.Len(t, decision.Results, 1)
	r := decision.Results[0]
	if r.Passed {
		return decided{Permit: true}
	}
	return decided{Reason: r.DenyReason}
}

// The catalog node's claims chain and the KAS's token reach the same decision,
// and the same reason, for the same person and resource: the resources reach
// the purchase source on both routes (opentdf-platform#78), so a buyer is
// looked up on each, exactly once.
func TestDenyReason_RoutesAgree(t *testing.T) {
	until := time.Now().Add(4 * time.Second)
	otherCreator := creatorSelfDef + "/value/" + soldCreator
	for _, tc := range []struct {
		name   string
		lookup *fakeLookup
		fqns   []string
		want   decided
		calls  int
	}{
		{"buyer", &fakeLookup{yes: map[string]time.Time{soldCreator: until}}, []string{soldValue}, decided{Permit: true}, 1},
		{"not a buyer", &fakeLookup{}, []string{unsoldValue}, decided{Reason: denyreason.SubscriptionAvailable}, 1},
		{"owner", &fakeLookup{}, []string{ownPurchaseValue}, decided{Permit: true}, 0},
		{"identity down", &fakeLookup{err: errors.New("identity down")}, []string{soldValue}, decided{Reason: denyreason.Unavailable}, 1},
		{"another creator's own content", &fakeLookup{}, []string{otherCreator}, decided{Reason: denyreason.OwnerOnly}, 0},
		{"a patron's content", &fakeLookup{}, []string{creatorDef + "/value/other"}, decided{Reason: denyreason.Denied}, 0},
		{"two axes", &fakeLookup{}, []string{unsoldValue, otherCreator}, decided{Reason: denyreason.Denied}, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			newPDP := func() *access.JustInTimePDP {
				svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
					[]configuredSource{pepPatreonSource(), creatorSelfSource(), purchaseWithLookup(tc.lookup)}, nil)
				return pdpFor(t, svc, patreonPolicy)
			}
			tc.lookup.calls = nil
			viaToken := decide(t, newPDP(), "arks-media", tokenIdentifier(signCWT(t, creatorClaims(time.Now().Add(time.Hour)))), tc.fqns...)
			assert.Len(t, tc.lookup.calls, tc.calls, "KAS route: looked up when the token resolves, never again on the sealed evidence")

			tc.lookup.calls = nil
			viaChain := decide(t, newPDP(), testPEP, chainIdentifier(claimsEntity(t, "e0", catalogCreatorClaims())), tc.fqns...)
			assert.Len(t, tc.lookup.calls, tc.calls, "catalog route")

			assert.Equal(t, tc.want, viaToken, "KAS route")
			assert.Equal(t, tc.want, viaChain, "catalog route")
		})
	}
}

// A device that caps a grant away denies with reason device on both routes:
// the KAS's token carrying the device (split into person and device) and the
// node's chain carrying it as an environment entity. Without one, both
// permit.
func TestDenyReason_DeviceRoutesAgree(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{pepPatreonSource()}, nil)
	pdp := pdpFor(t, svc, deviceRulesPolicy)
	exp := time.Now().Add(time.Hour)
	person := func() *entity.Entity { return claimsEntity(t, "e0", catalogCreatorClaims()) }

	t.Run("without a device", func(t *testing.T) {
		assert.Equal(t, decided{Permit: true}, decide(t, pdp, "arks-media", tokenIdentifier(signCWT(t, creatorClaims(exp))), statusFormer))
		assert.Equal(t, decided{Permit: true}, decide(t, pdp, testPEP, chainIdentifier(person()), statusFormer))
	})
	t.Run("managed device", func(t *testing.T) {
		claims := splitTokenClaims(exp)
		npe, ok := claims["arkavo_npe"].(map[string]any)
		require.True(t, ok)
		npe["class"] = chaindevice.ClassManaged
		want := decided{Reason: denyreason.Device}
		assert.Equal(t, want, decide(t, pdp, "arks-media", tokenIdentifier(signCWT(t, claims)), statusFormer), "KAS route")
		managed := deviceFor(t, "e1", creatorAccount, chaindevice.ClassManaged, iosAppHash, chaindevice.EnvProduction)
		assert.Equal(t, want, decide(t, pdp, testPEP, chainIdentifier(person(), managed), statusFormer), "catalog route")
	})
}

// No reason is given to a subject that is not a trusted person: a chain from
// a caller not on claims_chain_peps resolves as nobody.
func TestDenyReason_NotAPerson(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{purchaseWithLookup(&fakeLookup{})}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	assert.Equal(t, decided{}, decide(t, pdp, "not-a-pep", chainIdentifier(claimsEntity(t, "e0", catalogCreatorClaims())), unsoldValue))
}

// A publish is never given a reason.
func TestDenyReason_ReadOnly(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{purchaseWithLookup(&fakeLookup{})}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	ctx := callerContext(audit.ContextWithActorID(t.Context(), testPEP), testPEP)
	decision, err := pdp.GetDecision(ctx, chainIdentifier(claimsEntity(t, "e0", catalogCreatorClaims())),
		&policy.Action{Name: "publish"}, resourceOf(unsoldValue), nil, nil)
	require.NoError(t, err)
	require.False(t, decision.Results[0].Passed)
	assert.Empty(t, decision.Results[0].DenyReason)
}

// A source that cannot answer leaves the values it grants unanswered, so a
// patron is told to retry, not that they are not a member.
func TestDenyReason_SourceUnavailable(t *testing.T) {
	down := sourceOf(SourceConfig{ID: "patreon", Issuer: testIssuer, Grants: []string{campaignDef, tierDef}, PEPAssertable: true},
		fakeSource{err: errors.New("patreon down")})
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{down}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	assert.Equal(t, decided{Reason: denyreason.Unavailable},
		decide(t, pdp, testPEP, chainIdentifier(claimsEntity(t, "e0", catalogCreatorClaims())), creatorCampaign))
}
