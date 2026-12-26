package composite

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/entityresolution/source"
	access "github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/opentdf/platform/service/internal/denyreason"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// soldOfficial is the "everyone" value of a creator who is on neither list;
// viewerOfficial is viewerAccount's own.
const (
	soldOfficial   = officialDef + "/value/" + soldCreator
	viewerOfficial = officialDef + "/value/" + viewerAccount
)

// everyone is the two switches: who reads, and who publishes.
type everyone struct{ read, publish bool }

var (
	bothOn   = everyone{read: true, publish: true}
	readOnly = everyone{read: true}
	bothOff  = everyone{}
)

// officialWith is officialSource with the switches set as given.
func officialWith(on everyone) configuredSource {
	opts := fixedOptions{
		Values: []string{officialAccount}, Publishers: []string{officialAccount},
		EveryAccountRead: on.read, EveryAccountPublish: on.publish,
	}
	sc := SourceConfig{
		ID: "official", Type: typeFixed, Issuer: testIssuer,
		Grants: []string{officialDef}, Actions: []string{"read", "publish"},
		PEPAssertable: true,
	}
	return sourceOf(sc, newFixedSource(officialDef, opts))
}

// everyonePDP is the patreon, creator, official and purchase sources with the switches set as given, arks
// answering status, and lookup as identity's purchase lookup.
func everyonePDP(t *testing.T, on everyone, status error, lookup purchaseLookup) *access.JustInTimePDP {
	t.Helper()
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{
		pepPatreonSource(), pepIdentityCore(), officialWith(on), purchaseWithLookup(lookup),
	}, nil)
	svc.publishing = fakePublishing{err: status}
	return pdpFor(t, svc, patreonPolicy)
}

// everyoneRoutes is one person as each caller names them: by token (the KAS
// and arks) and by claims chain (the catalog node).
func everyoneRoutes(t *testing.T, claims map[string]any) map[string]*authzV2.EntityIdentifier {
	t.Helper()
	chain := map[string]any{}
	for k, v := range claims {
		if k != "exp" {
			chain[k] = v
		}
	}
	return map[string]*authzV2.EntityIdentifier{
		"arks-media": tokenIdentifier(signCWT(t, claims)),
		testPEP:      chainIdentifier(claimsEntity(t, "e0", chain)),
	}
}

// everyoneDecision asks on both routes, which must agree.
func everyoneDecision(t *testing.T, on everyone, status error, action string, claims map[string]any, fqns ...string) bool {
	t.Helper()
	pdp := everyonePDP(t, on, status, &fakeLookup{})
	var got []bool
	for caller, id := range everyoneRoutes(t, claims) {
		got = append(got, permittedTo(t, pdp, caller, action, id, fqns...))
	}
	require.Equal(t, got[0], got[1], "the KAS and catalog routes must agree")
	return got[0]
}

func TestEveryAccount_AnyPersonReadsAnyAccountsValue(t *testing.T) {
	viewer := accountClaims(viewerAccount)
	assert.True(t, everyoneDecision(t, bothOn, nil, "read", viewer, soldOfficial), "a creator on no list")
	assert.True(t, everyoneDecision(t, bothOn, nil, "read", viewer, strings.ToUpper(soldOfficial)), "FQNs compare in lower case")
	assert.True(t, everyoneDecision(t, bothOn, nil, "read", viewer, officialValue), "the listed account still")
}

// Off, which is the default, only the lists count.
func TestEveryAccount_OffLeavesTheLists(t *testing.T) {
	creator := accountClaims(viewerAccount, publishValue)
	official := accountClaims(officialAccount, publishValue)
	assert.False(t, everyoneDecision(t, bothOff, nil, "read", creator, soldOfficial))
	assert.False(t, everyoneDecision(t, bothOff, nil, "read", creator, viewerOfficial), "not even their own")
	assert.False(t, everyoneDecision(t, bothOff, nil, "publish", creator, viewerOfficial))
	assert.True(t, everyoneDecision(t, bothOff, nil, "read", creator, officialValue))
	assert.True(t, everyoneDecision(t, bothOff, nil, "publish", official, officialValue))

	listed := newFixedSource(officialDef, fixedOptions{
		Values: []string{officialAccount, viewerAccount}, Publishers: []string{officialAccount},
	})
	res, err := listed.Resolve(t.Context(), source.Subject{
		Kind: source.KindPerson, Trust: source.TrustVerified, AccountID: viewerAccount,
	}, source.Query{})
	require.NoError(t, err)
	assert.Contains(t, res.Grants, source.Grant{FQN: viewerOfficial, Actions: []string{"read"}},
		"a listed value whose account is not a publisher")

	opts, err := decodeFixedOptions(map[string]any{"values": []any{officialAccount}})
	require.NoError(t, err)
	assert.False(t, opts.EveryAccountRead || opts.EveryAccountPublish, "a config that names neither")
}

// Publishing keeps its two conditions: the creator entitlement, and arks
// answering that the account is not suspended.
func TestEveryAccount_PublishOwnValue(t *testing.T) {
	creator := accountClaims(viewerAccount, publishValue)
	assert.True(t, everyoneDecision(t, bothOn, nil, "publish", creator, viewerOfficial))
	assert.False(t, everyoneDecision(t, bothOn, nil, "publish", accountClaims(viewerAccount), viewerOfficial),
		"without the creator entitlement")
	assert.False(t, everyoneDecision(t, bothOn, suspended(), "publish", creator, viewerOfficial), "suspended")
	assert.False(t, everyoneDecision(t, bothOn, denied(publishingstatus.ReasonUnreachable), "publish", creator, viewerOfficial),
		"arks cannot be asked")
	assert.False(t, everyoneDecision(t, bothOn, nil, "publish", creator, soldOfficial), "another account's value")
	assert.False(t, everyoneDecision(t, bothOn, nil, "publish", creator, officialValue), "the official account's value")
}

// Publishing stopped, reading left on: no creator publishes to everyone any
// more but the listed one, and what is published stays open, the free
// recordings to everyone and the paid ones to their buyers.
func TestEveryAccount_PublishingStoppedKeepsReading(t *testing.T) {
	creator := accountClaims(viewerAccount, publishValue)
	assert.False(t, everyoneDecision(t, readOnly, nil, "publish", creator, viewerOfficial), "a new publish")
	assert.True(t, everyoneDecision(t, readOnly, nil, "publish", accountClaims(officialAccount, publishValue), officialValue),
		"the listed publisher")
	assert.True(t, everyoneDecision(t, readOnly, nil, "read", creator, viewerOfficial), "their own")

	bought := &fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(4 * time.Second)}}
	for name, tc := range map[string]struct {
		lookup *fakeLookup
		paid   decided
	}{
		"buyer":       {bought, decided{Permit: true}},
		"not a buyer": {&fakeLookup{}, decided{Reason: denyreason.SubscriptionAvailable}},
	} {
		pdp := everyonePDP(t, readOnly, nil, tc.lookup)
		for caller, id := range everyoneRoutes(t, accountClaims(viewerAccount)) {
			assert.Equal(t, decided{Permit: true}, decide(t, pdp, caller, id, soldOfficial), "free, "+name+" via "+caller)
			assert.Equal(t, tc.paid, decide(t, pdp, caller, id, soldOfficial, soldValue), "paid, "+name+" via "+caller)
		}
	}
}

// The publish conditions apply whichever source is listed first for a value:
// one that reads it beside its owner changes neither.
func TestEveryAccount_PublishConditionsWhateverTheOrder(t *testing.T) {
	const ownOfficial, ownPurchase = officialDef + "/value/" + moderatorAccount, purchaseDef + "/value/" + moderatorAccount
	sc := reviewConfig()
	sc.Grants = []string{moderationDefinition, officialDef, purchaseDef}
	reviews := &fakeReviews{open: map[string]string{ownOfficial: "r-1", ownPurchase: "r-1"}}
	review := sourceOf(sc, newReviewSource(sc.Grants, reviews, logger.CreateTestLogger()))
	owners := []configuredSource{pepIdentityCore(), officialWith(bothOn), purchaseConfigured()}
	entitled := moderatorClaims("moderator")
	entitled["arkavo_entitlements"] = accountClaims(moderatorAccount, publishValue)["arkavo_entitlements"]

	for order, sources := range map[string][]configuredSource{
		"review first": append([]configuredSource{review}, owners...),
		"review last":  append(slices.Clone(owners), review),
	} {
		for name, tc := range map[string]struct {
			claims map[string]any
			status error
			want   bool
		}{
			"creator":             {entitled, nil, true},
			"suspended creator":   {entitled, suspended(), false},
			"without entitlement": {moderatorClaims("moderator"), nil, false},
		} {
			svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), sources, nil)
			svc.publishing = fakePublishing{err: tc.status}
			pdp := pdpFor(t, svc, patreonPolicy)
			for _, fqn := range []string{ownOfficial, ownPurchase} {
				id := tokenIdentifier(signCWT(t, tc.claims))
				assert.Equal(t, tc.want, permittedTo(t, pdp, "arks-media", "publish", id, fqn), "%s, %s: %s", order, name, fqn)
				assert.True(t, permittedTo(t, pdp, "arks-media", "read", id, fqn), "%s, %s: read %s", order, name, fqn)
			}
		}
	}
}

// Reading depends on the reader alone, so what a creator sold stays open to
// its buyers when the creator lapses or is suspended.
func TestEveryAccount_ReadIgnoresPublishingStatus(t *testing.T) {
	lapsed := accountClaims(viewerAccount)
	assert.True(t, everyoneDecision(t, bothOn, suspended(), "read", lapsed, viewerOfficial), "their own")

	lookup := &fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(4 * time.Second)}}
	pdp := everyonePDP(t, bothOn, suspended(), lookup)
	for caller, id := range everyoneRoutes(t, accountClaims(viewerAccount)) {
		assert.Equal(t, decided{Permit: true}, decide(t, pdp, caller, id, soldOfficial, soldValue), caller)
	}
}

// Only a bare account ID of the source's own definition is a value.
func TestEveryAccount_OnlyAccountIDs(t *testing.T) {
	src := officialWith(bothOn).src
	resolve := func(resources ...string) []string {
		res, err := src.Resolve(t.Context(), source.Subject{
			Kind: source.KindPerson, Trust: source.TrustVerified, AccountID: strings.ToUpper(viewerAccount),
		}, source.Query{Resources: resources})
		require.NoError(t, err)
		var out []string
		for _, g := range res.Grants {
			out = append(out, g.FQN)
		}
		return out
	}
	base := []string{officialValue, viewerOfficial}
	assert.ElementsMatch(t, base, resolve())
	assert.ElementsMatch(t, append([]string{soldOfficial}, base...),
		resolve(soldOfficial, soldOfficial, viewerOfficial, officialValue), "each value once")
	for _, other := range []string{
		officialDef,
		officialDef + "/value/*",
		officialDef + "/value/everyone",
		officialDef + "/value/arkavo:" + soldCreator,
		officialDef + "/value/" + soldCreator + "/x",
		officialDef + "/value/" + soldCreator[:35],
		officialDef + "s/value/" + soldCreator,
		soldValue,
		"https://example.com/attr/official/value/" + soldCreator,
	} {
		assert.ElementsMatch(t, base, resolve(other), other)
	}
}

func TestEveryAccount_OnlyTrustedPersons(t *testing.T) {
	src := officialWith(bothOn).src
	q := source.Query{Resources: []string{soldOfficial}}
	for name, subject := range map[string]source.Subject{
		"agent":      {Kind: source.KindAgent, Trust: source.TrustVerified, AccountID: viewerAccount},
		"device":     {Kind: source.KindDevice, Trust: source.TrustVerified, AccountID: viewerAccount},
		"untrusted":  {Kind: source.KindPerson, Trust: source.TrustNone, AccountID: viewerAccount},
		"no account": {Kind: source.KindPerson, Trust: source.TrustVerified},
	} {
		res, err := src.Resolve(t.Context(), subject, q)
		require.NoError(t, err)
		assert.Empty(t, res.Grants, name)
		assert.Equal(t, source.OutcomeNotApplicable, res.Outcome, name)
	}

	pdp := everyonePDP(t, bothOn, nil, &fakeLookup{})
	stranger := chainIdentifier(claimsEntity(t, "e0", map[string]any{
		"iss": testIssuer, "sub": viewerAccount, "arkavo_account_id": viewerAccount,
	}))
	assert.False(t, permittedTo(t, pdp, "not-a-pep", "read", stranger, soldOfficial), "a chain from a caller not allowed one")
	inChain := chainIdentifier(claimsEntity(t, "e0", map[string]any{
		chaindevice.SubjectTokenClaim: signCWT(t, accountClaims(viewerAccount)),
	}))
	assert.True(t, permittedTo(t, pdp, "not-a-pep", "read", inChain, soldOfficial), "the person's own token in a chain")
}

// One call for a page's keys, as the KAS makes it: the free recording opens
// whatever identity answers, and the paid one, sealed to both, only for a
// buyer.
func TestEveryAccount_FreeOpensWhenThePurchaseLookupFails(t *testing.T) {
	bought := &fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(4 * time.Second)}}
	for name, tc := range map[string]struct {
		lookup *fakeLookup
		paid   decided
	}{
		"bought":        {bought, decided{Permit: true}},
		"not bought":    {&fakeLookup{}, decided{Reason: denyreason.SubscriptionAvailable}},
		"identity down": {&fakeLookup{err: errors.New("identity down")}, decided{Reason: denyreason.Unavailable}},
		"identity slow": {&fakeLookup{delay: time.Minute}, decided{Reason: denyreason.Unavailable}},
	} {
		t.Run(name, func(t *testing.T) {
			pdp := everyonePDP(t, bothOn, nil, tc.lookup)
			for caller, id := range everyoneRoutes(t, accountClaims(viewerAccount)) {
				free, paid := resourceOf(soldOfficial)[0], resourceOf(soldOfficial, soldValue)[0]
				free.EphemeralId, paid.EphemeralId = "free", "paid"
				ctx := callerContext(audit.ContextWithActorID(t.Context(), caller), caller)
				decision, err := pdp.GetDecision(ctx, id, &policy.Action{Name: "read"},
					[]*authzV2.Resource{free, paid}, nil, nil)
				require.NoError(t, err)
				require.Len(t, decision.Results, 2)
				got := map[string]decided{}
				for _, r := range decision.Results {
					got[r.ResourceID] = decided{Permit: r.Passed}
					if !r.Passed {
						got[r.ResourceID] = decided{Reason: r.DenyReason}
					}
				}
				assert.Equal(t, map[string]decided{"free": {Permit: true}, "paid": tc.paid}, got, caller)
			}
		})
	}
}

// Buying does not open the page's own value while both switches are off: every
// attribute is needed.
func TestEveryAccount_BothAudiencesAreNeeded(t *testing.T) {
	bought := &fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(4 * time.Second)}}
	pdp := everyonePDP(t, bothOff, nil, bought)
	for caller, id := range everyoneRoutes(t, accountClaims(viewerAccount)) {
		assert.False(t, permitted(t, pdp, caller, id, soldOfficial, soldValue), caller)
		assert.True(t, permitted(t, pdp, caller, id, soldValue), caller)
	}
}

// everyAccountConfig is validConfig with a fixed source of grants whose
// options are opts, and arks to ask about suspensions.
func everyAccountConfig(grants string, opts map[string]any, actions ...string) Config {
	c := validConfig()
	c.Constraints.PublishingStatus = publishingstatus.Config{
		URL: "https://platform.example.com", IdentityURL: "https://identity.example.com",
		ClientID: "c", ClientSecret: "s",
	}
	c.Sources = append(c.Sources, SourceConfig{
		ID: "official", Type: typeFixed, Issuer: testIssuer,
		Grants: []string{grants}, Actions: actions, Options: opts,
	})
	return c
}

func TestValidate_EveryAccount(t *testing.T) {
	validate := func(read, publish any, values, publishers []any, actions ...string) error {
		return everyAccountConfig(officialDef, map[string]any{
			"values": values, "publishers": publishers,
			"every_account_read": read, "every_account_publish": publish,
		}, actions...).Validate()
	}
	listed := []any{officialAccount}
	require.NoError(t, validate(true, true, listed, listed, "read", "publish"))
	require.NoError(t, validate(true, false, listed, listed, "read", "publish"))
	require.NoError(t, validate(false, false, listed, listed, "read", "publish"))
	require.NoError(t, validate(true, false, listed, nil, "read"), "a source that publishes nothing")
	require.ErrorContains(t, validate(false, true, listed, listed, "read", "publish"),
		"every_account_publish needs every_account_read")
	require.ErrorContains(t, validate(true, false, []any{"none", officialAccount}, listed, "read", "publish"),
		"every_account_read needs every value to be an account ID")
	require.ErrorContains(t, validate(true, true, listed, nil, "read"), "every_account_publish needs publish")
	require.ErrorContains(t, validate("yes", false, listed, listed, "read", "publish"), "every_account_read")
}

// Without publishing_status nobody is asked whether a creator is suspended,
// so every creator publishing needs it. Reading, or the listed publishers
// alone, do not.
func TestValidate_EveryAccountPublishNeedsPublishingStatus(t *testing.T) {
	for _, tc := range []struct{ read, publish, refused bool }{
		{true, true, true}, {true, false, false}, {false, false, false},
	} {
		c := everyAccountConfig(officialDef, map[string]any{
			"values": []any{officialAccount}, "publishers": []any{officialAccount},
			"every_account_read": tc.read, "every_account_publish": tc.publish,
		}, "read", "publish")
		require.NoError(t, c.Validate())
		c.Constraints.PublishingStatus = publishingstatus.Config{}
		if err := c.Validate(); tc.refused {
			require.ErrorContains(t, err, "every_account_publish needs constraints.publishing_status")
		} else {
			require.NoError(t, err)
		}
	}
}

// The switches open values to every signed-in person, so only the definition
// that means just that takes them.
func TestValidate_EveryAccountOnlyOnOfficial(t *testing.T) {
	for _, def := range []string{purchaseDef, creatorSelfDef, "https://example.com/attr/official"} {
		for _, on := range []bool{true, false} {
			err := everyAccountConfig(def, map[string]any{
				"values": []any{officialAccount}, "every_account_read": on,
			}, "read").Validate()
			if on {
				require.ErrorContains(t, err, "every_account_read and every_account_publish are only for "+officialDef, def)
			} else {
				require.NoError(t, err, def)
			}
		}
	}
	require.NoError(t, everyAccountConfig(strings.ToUpper(officialDef[:len("https://arkavo.net")])+"/attr/Official",
		map[string]any{"values": []any{officialAccount}, "every_account_read": true}, "read").Validate(),
		"definitions compare in lower case")
}

// The switches reach the running source from the config file.
func TestRegister_EveryAccount(t *testing.T) {
	const body = `      - id: official
        type: fixed
        issuer: https://identity.arkavo.net
        grants: [https://arkavo.net/attr/official]
        values: [` + officialAccount + `]
        publishers: [` + officialAccount + `]
        actions: [read, publish]
%s    constraints:
      publishing_status:
        url: https://platform.example.com
        identity_url: https://identity.example.com
        client_id: c
        client_secret: s
`
	const read, publish = "        every_account_read: true\n", "        every_account_publish: true\n"
	for switches, want := range map[string][]source.Grant{
		"": {{FQN: officialValue, Actions: []string{"read"}}},
		read: {
			{FQN: officialValue, Actions: []string{"read"}},
			{FQN: viewerOfficial, Actions: []string{"read"}},
			{FQN: soldOfficial, Actions: []string{"read"}},
		},
		read + publish: {
			{FQN: officialValue, Actions: []string{"read"}},
			{FQN: viewerOfficial, Actions: []string{"read", "publish"}},
			{FQN: soldOfficial, Actions: []string{"read"}},
		},
	} {
		svc, err := Register(loadServiceConfig(t, registerBody+fmt.Sprintf(body, switches)), testLogger(t))
		require.NoError(t, err)
		src := svc.sources[len(svc.sources)-1]
		require.Equal(t, "official", src.id)
		res, err := src.src.Resolve(t.Context(), source.Subject{
			Kind: source.KindPerson, Trust: source.TrustVerified, AccountID: viewerAccount,
		}, source.Query{Resources: []string{soldOfficial}})
		require.NoError(t, err)
		assert.Equal(t, want, res.Grants, switches)
	}
}
