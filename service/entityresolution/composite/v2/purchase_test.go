package composite

import (
	"strings"
	"testing"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/publishingstatus"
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
	return sourceOf(sc, newPurchaseSource(sc.Grants[0]))
}

func TestPurchaseSource_OwnAccountValue(t *testing.T) {
	src := newPurchaseSource(purchaseDef)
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
	src := newPurchaseSource(purchaseDef)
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
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{purchaseConfigured()}, nil)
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

// Without the arkavo-creator entitlement, the own value's publish still
// asks arks.
func TestPurchase_SuspensionCheckedWithoutCreatorEntitlement(t *testing.T) {
	var calls int
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{purchaseConfigured()}, nil)
	svc.publishing = fakePublishing{err: suspended(), calls: &calls}
	ev := creatorEvidence(t, svc)
	assert.Equal(t, []string{"read"}, ownPurchaseActions(ev))
	assert.Equal(t, 1, calls)
}

// A read-only purchase grant is not a publishing grant: no call to arks.
func TestPurchase_ReadOnlyNoCall(t *testing.T) {
	var calls int
	sc := purchaseSourceConfig()
	sc.Actions = []string{"read"}
	svc := newTestService(t, testConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{sourceOf(sc, newPurchaseSource(purchaseDef))}, nil)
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
