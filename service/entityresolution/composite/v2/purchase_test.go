package composite

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/internal/purchasestatus"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	purchaseDef      = "https://arkavo.net/attr/purchase"
	ownPurchaseValue = purchaseDef + "/value/" + creatorAccount
)

func purchaseSourceConfig() SourceConfig {
	return SourceConfig{
		ID: "purchase", Type: typePurchase, Issuer: testIssuer,
		Grants:        []string{purchaseDef},
		Actions:       []string{"read", "publish"},
		Subjects:      []source.Kind{source.KindPerson},
		PEPAssertable: true,
	}
}

func purchaseConfigured() configuredSource {
	sc := purchaseSourceConfig()
	return sourceOf(sc, newPurchaseSource(sc.Grants[0], nil))
}

func TestPurchaseSource_OwnAccountValue(t *testing.T) {
	src := newPurchaseSource(purchaseDef, nil)
	for name, tc := range map[string]struct {
		account string
		want    string
	}{
		"lowercase uuid": {creatorAccount, ownPurchaseValue},
		"uppercase uuid": {"6F1C2D3E-0000-4000-8000-00000000ABCD", purchaseDef + "/value/6f1c2d3e-0000-4000-8000-00000000abcd"},
	} {
		t.Run(name, func(t *testing.T) {
			for _, trust := range []source.Trust{source.TrustVerified, source.TrustPEP} {
				res, err := src.Resolve(t.Context(), source.Subject{
					Claims: map[string]any{"sub": "x"}, Kind: source.KindPerson, AccountID: tc.account, Trust: trust,
				}, source.Query{})
				require.NoError(t, err)
				assert.Equal(t, source.OutcomeComplete, res.Outcome)
				require.Len(t, res.Grants, 1)
				assert.Equal(t, tc.want, res.Grants[0].FQN)
				assert.Empty(t, res.Grants[0].Actions, "the source's configured actions apply")
			}
		})
	}
}

func TestPurchaseSource_NoGrant(t *testing.T) {
	src := newPurchaseSource(purchaseDef, nil)
	person := func(account string) source.Subject {
		return source.Subject{Kind: source.KindPerson, AccountID: account, Trust: source.TrustVerified}
	}
	for name, subj := range map[string]source.Subject{
		"no account":        person(""),
		"not a uuid":        person("abc"),
		"path in account":   person("../value/00000000-0000-0000-0000-000000000001"),
		"slash suffix":      person(creatorAccount + "/x"),
		"braced uuid":       person("{" + creatorAccount + "}"),
		"uuid without dash": person(strings.ReplaceAll(creatorAccount, "-", "")),
		"trailing space":    person(creatorAccount + " "),
		"agent":             {Kind: source.KindAgent, AccountID: creatorAccount, Trust: source.TrustVerified},
		"device":            {Kind: source.KindDevice, AccountID: creatorAccount, Trust: source.TrustVerified},
		"no trust":          {Kind: source.KindPerson, AccountID: creatorAccount, Trust: source.TrustNone},
	} {
		t.Run(name, func(t *testing.T) {
			res, err := src.Resolve(t.Context(), subj, source.Query{})
			require.NoError(t, err)
			assert.Empty(t, res.Grants)
			assert.Equal(t, source.OutcomeNotApplicable, res.Outcome)
		})
	}
}

// The resolver seals the own value with read and publish, whatever the
// resources asked about, and never a value of another account.
func TestPurchase_TokenEvidence(t *testing.T) {
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{identityCoreSource(), purchaseConfigured()}, nil)
	other := purchaseDef + "/value/00000000-0000-0000-0000-000000000bad"
	ev := tokenEvidence(t, svc, signCWT(t, creatorClaims(time.Now().Add(time.Hour))), resourceOf(other, ownPurchaseValue)...)
	got := map[string][]string{}
	for _, g := range ev.Grants {
		got[g.FQN] = g.Actions
	}
	assert.ElementsMatch(t, []string{"read", "publish"}, got[ownPurchaseValue])
	assert.NotContains(t, got, other)
}

func TestPurchase_PEPChain(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{pepIdentityCoreSource(), purchaseConfigured()}, nil)
	reps := resolveAs(callerContext(t.Context(), testPEP), t, svc, claimsEntity(t, "catalog-subject", catalogCreatorClaims()))
	assert.ElementsMatch(t, []string{"read", "publish"}, entitlements(reps[0])[ownPurchaseValue])
}

func purchasePublishingService(t *testing.T, checker publishingstatus.Checker) *Service {
	t.Helper()
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{identityCoreSource(), patreonSource(), purchaseConfigured()}, nil)
	svc.publishing = checker
	return svc
}

func ownPurchaseActions(ev evidence) []string {
	for _, g := range ev.Grants {
		if g.FQN == ownPurchaseValue {
			return g.Actions
		}
	}
	return nil
}

// A suspended creator, or one whose status cannot be read, keeps reading
// their own sold content but cannot publish under it.
func TestPurchase_SuspensionStripsPublish(t *testing.T) {
	for name, err := range map[string]error{
		"suspended":   suspended(),
		"unreachable": denied(publishingstatus.ReasonUnreachable),
	} {
		t.Run(name, func(t *testing.T) {
			ev := creatorEvidence(t, purchasePublishingService(t, fakePublishing{err: err}))
			assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
			assert.NotContains(t, grantFQNs(ev), publishValue)
			assert.Contains(t, grantFQNs(ev), creatorCampaign)
		})
	}
}

func TestPurchase_NotSuspendedKeepsPublish(t *testing.T) {
	ev := creatorEvidence(t, purchasePublishingService(t, fakePublishing{}))
	assert.ElementsMatch(t, []string{"read", "publish"}, ownPurchaseActions(ev))
}

// Without the arkavo-creator publish entitlement the own value carries no
// publish, so a viewer holds no publishing grant and arks is never asked.
func TestPurchase_NoCreatorEntitlementNoPublish(t *testing.T) {
	var calls int
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{purchaseConfigured()}, nil)
	svc.publishing = fakePublishing{calls: &calls}
	ev := creatorEvidence(t, svc)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
	assert.Zero(t, calls)
}

// A read-only purchase grant is not a publishing grant: no call to arks.
func TestPurchase_ReadOnlyNoCall(t *testing.T) {
	var calls int
	sc := purchaseSourceConfig()
	sc.Actions = []string{"read"}
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{sourceOf(sc, newPurchaseSource(purchaseDef, nil))}, nil)
	svc.publishing = fakePublishing{err: suspended(), calls: &calls}
	ev := creatorEvidence(t, svc)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
	assert.Zero(t, calls)
}

func TestValidate_Purchase(t *testing.T) {
	withPurchase := func(mutate func(*SourceConfig)) Config {
		c := validConfig()
		sc := purchaseSourceConfig()
		if mutate != nil {
			mutate(&sc)
		}
		c.Sources = append(c.Sources, sc)
		return c
	}
	require.NoError(t, withPurchase(nil).Validate())
	require.NoError(t, withPurchase(func(sc *SourceConfig) { sc.Subjects = nil }).Validate(), "subjects default; the source serves persons alone")

	for name, tc := range map[string]struct {
		mutate func(*SourceConfig)
		want   []string
	}{
		"another definition": {func(sc *SourceConfig) { sc.Grants = []string{"https://arkavo.net/attr/other"} }, []string{"purchase", purchaseDef}},
		"two definitions":    {func(sc *SourceConfig) { sc.Grants = append(sc.Grants, "https://arkavo.net/attr/other") }, []string{"purchase", purchaseDef}},
		"unknown action":     {func(sc *SourceConfig) { sc.Actions = []string{"read", "delete"} }, []string{"purchase", "delete"}},
		"agent subjects":     {func(sc *SourceConfig) { sc.Subjects = []source.Kind{source.KindPerson, source.KindAgent} }, []string{"purchase", "person"}},
		"unknown option":     {func(sc *SourceConfig) { sc.Options = map[string]any{"claim": "x"} }, []string{"purchase", "claim"}},
	} {
		t.Run(name, func(t *testing.T) {
			err := withPurchase(tc.mutate).Validate()
			require.Error(t, err)
			for _, w := range tc.want {
				assert.Contains(t, err.Error(), w)
			}
		})
	}
}

const (
	soldCreator   = "6f1c2d3e-0000-4000-8000-00000000abcd"
	soldValue     = purchaseDef + "/value/" + soldCreator
	unsoldCreator = "6f1c2d3e-0000-4000-8000-00000000dead"
	unsoldValue   = purchaseDef + "/value/" + unsoldCreator
)

// fakeLookup answers yes until until for the creators in yes, no for the
// rest, and records each call.
type fakeLookup struct {
	mu    sync.Mutex
	yes   map[string]time.Time
	err   error
	delay time.Duration
	calls []string
}

func (f *fakeLookup) Lookup(ctx context.Context, buyer, creator string) (time.Time, error) {
	f.mu.Lock()
	f.calls = append(f.calls, buyer+"/"+creator)
	until, ok := f.yes[creator]
	f.mu.Unlock()
	if f.delay > 0 {
		select {
		case <-time.After(f.delay):
		case <-ctx.Done():
			return time.Time{}, ctx.Err()
		}
	}
	if f.err != nil {
		return time.Time{}, f.err
	}
	if !ok {
		return time.Time{}, purchasestatus.ErrNoPurchase
	}
	return until, nil
}

func purchaseWithLookup(lookup purchaseLookup) configuredSource {
	sc := purchaseSourceConfig()
	return sourceOf(sc, newPurchaseSource(purchaseDefinition, lookup))
}

func buyerEvidence(t *testing.T, lookup purchaseLookup, resources ...string) evidence {
	t.Helper()
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{purchaseWithLookup(lookup)}, nil)
	return tokenEvidence(t, svc, signCWT(t, creatorClaims(time.Now().Add(time.Hour))), resourceOf(resources...)...)
}

func grantOf(ev evidence, fqn string) (sealedGrant, bool) {
	for _, g := range ev.Grants {
		if g.FQN == fqn {
			return g, true
		}
	}
	return sealedGrant{}, false
}

// A buyer gets read, never publish, on a creator identity says they bought,
// expiring when the lookup's answer lapses; nothing on one they did not.
func TestPurchase_BuyerRead(t *testing.T) {
	until := time.Now().Add(4 * time.Second).Truncate(time.Second)
	lookup := &fakeLookup{yes: map[string]time.Time{soldCreator: until}}
	ev := buyerEvidence(t, lookup, strings.ToUpper(soldValue), unsoldValue)

	g, ok := grantOf(ev, soldValue)
	require.True(t, ok)
	assert.Equal(t, []string{"read"}, g.Actions)
	wantExp := until.Unix()
	assert.Equal(t, wantExp, g.Exp)
	_, ok = grantOf(ev, unsoldValue)
	assert.False(t, ok)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev), "the own value is unchanged: no creator entitlement, so no publish")
	assert.ElementsMatch(t, []string{creatorAccount + "/" + soldCreator, creatorAccount + "/" + unsoldCreator}, lookup.calls)
}

func TestPurchase_LookupScope(t *testing.T) {
	lookup := &fakeLookup{yes: map[string]time.Time{}}
	resources := []string{
		ownPurchaseValue,     // own: never looked up
		soldValue, soldValue, // asked once
		purchaseDef + "/value/not-a-uuid",       // malformed
		perCreatorDef + "/value/" + soldCreator, // another definition
	}
	for i := range maxPurchaseLookups + 4 {
		resources = append(resources, fmt.Sprintf("%s/value/00000000-0000-4000-8000-%012d", purchaseDef, i))
	}
	buyerEvidence(t, lookup, resources...)
	assert.Len(t, lookup.calls, maxPurchaseLookups)
	assert.Contains(t, lookup.calls, creatorAccount+"/"+soldCreator, "listed first, so within the cap")
	assert.NotContains(t, lookup.calls, creatorAccount+"/"+creatorAccount)
}

func TestPurchase_NoResourcesNoLookup(t *testing.T) {
	lookup := &fakeLookup{}
	ev := buyerEvidence(t, lookup)
	assert.Empty(t, lookup.calls)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
}

// Identity failing or slow denies the buyer and keeps the own value: the
// source answers before the resolver's deadline.
func TestPurchase_LookupFailureKeepsOwnValue(t *testing.T) {
	for name, lookup := range map[string]*fakeLookup{
		"error": {err: errors.New("identity down")},
		"slow":  {yes: map[string]time.Time{soldCreator: time.Now().Add(time.Hour)}, delay: time.Second},
	} {
		t.Run(name, func(t *testing.T) {
			ev := buyerEvidence(t, lookup, soldValue)
			_, ok := grantOf(ev, soldValue)
			assert.False(t, ok)
			assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
			assert.Equal(t, source.OutcomeComplete, ev.Outcomes["purchase"])
		})
	}
}

// A buyer's read is not a publishing grant: suspension does not touch it.
func TestPurchase_SuspensionLeavesBuyerRead(t *testing.T) {
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{purchaseWithLookup(&fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(time.Hour)}})}, nil)
	svc.publishing = fakePublishing{err: suspended()}
	ev := tokenEvidence(t, svc, signCWT(t, creatorClaims(time.Now().Add(time.Hour))), resourceOf(soldValue)...)
	g, ok := grantOf(ev, soldValue)
	require.True(t, ok)
	assert.Equal(t, []string{"read"}, g.Actions)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
}

func TestValidate_PurchaseLookup(t *testing.T) {
	lookup := purchasestatus.Config{URL: "https://identity.example.com", ClientID: "c", ClientSecret: "s"}
	c := validConfig()
	c.Sources = append(c.Sources, purchaseSourceConfig())
	c.PurchaseLookup = lookup
	require.NoError(t, c.Validate())

	c = validConfig()
	c.PurchaseLookup = lookup
	require.ErrorContains(t, c.Validate(), "no source has type purchase")

	c = validConfig()
	c.Sources = append(c.Sources, purchaseSourceConfig())
	c.PurchaseLookup = purchasestatus.Config{URL: "https://identity.example.com", ClientID: "c"}
	require.ErrorContains(t, c.Validate(), "purchase_lookup")
	assert.NotContains(t, fmt.Sprint(Config{PurchaseLookup: lookup}), "client_secret: s")
}

// The evidence notes which creators identity said no for and which it could
// not answer for, so a deny can offer a subscription only on a real no.
func TestPurchase_Notes(t *testing.T) {
	overflow := make([]string, 0, maxPurchaseLookups+1)
	for i := range maxPurchaseLookups + 1 {
		overflow = append(overflow, fmt.Sprintf("%s/value/00000000-0000-4000-8000-%012d", purchaseDef, i))
	}
	for name, tc := range map[string]struct {
		lookup     *fakeLookup
		resources  []string
		refused    []string
		unanswered []string
	}{
		"yes and no": {
			&fakeLookup{yes: map[string]time.Time{soldCreator: time.Now().Add(time.Hour)}},
			[]string{soldValue, unsoldValue},
			[]string{unsoldValue},
			nil,
		},
		"identity down": {&fakeLookup{err: errors.New("identity down")}, []string{unsoldValue}, nil, []string{unsoldValue}},
		"too slow":      {&fakeLookup{delay: time.Second}, []string{unsoldValue}, nil, []string{unsoldValue}},
		"past the cap":  {&fakeLookup{}, overflow, overflow[:maxPurchaseLookups], overflow[maxPurchaseLookups:]},
	} {
		t.Run(name, func(t *testing.T) {
			ev := buyerEvidence(t, tc.lookup, tc.resources...)
			require.NotNil(t, ev.Notes)
			assert.True(t, ev.Notes.Person)
			assert.ElementsMatch(t, tc.refused, ev.Notes.Refused)
			assert.ElementsMatch(t, tc.unanswered, ev.Notes.Unanswered)
		})
	}
}
