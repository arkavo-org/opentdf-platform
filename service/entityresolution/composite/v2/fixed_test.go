package composite

import (
	"testing"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	officialDef     = "https://arkavo.net/attr/official"
	officialAccount = "00000000-0000-0000-0000-0000000a4a40"
	officialValue   = officialDef + "/value/" + officialAccount
	viewerAccount   = "00000000-0000-0000-0000-0000000f0110"
)

// officialSource is the production shape: the official account's value read
// by every trusted person, published under by that account alone.
func officialSource() configuredSource {
	opts := fixedOptions{Values: []string{officialAccount}, Publishers: []string{officialAccount}}
	sc := SourceConfig{
		ID: "official", Type: typeFixed, Issuer: testIssuer,
		Grants: []string{officialDef}, Actions: []string{"read", "publish"},
		PEPAssertable: true,
	}
	return sourceOf(sc, newFixedSource(officialDef, opts))
}

// pepIdentityCore is identity-core, pep_assertable as production sets it.
func pepIdentityCore() configuredSource {
	sc := SourceConfig{
		ID: "identity-core", Issuer: testIssuer, Grants: []string{creatorDef},
		Actions: []string{"publish"}, PEPAssertable: true,
	}
	return sourceOf(sc, newTokenClaimsSource("arkavo_entitlements", sc.Grants))
}

func accountClaims(account string, entitlements ...any) map[string]any {
	return map[string]any{
		"iss":                 testIssuer,
		"sub":                 account,
		"exp":                 time.Now().Add(time.Hour),
		"arkavo_account_id":   account,
		"arkavo_entitlements": entitlements,
	}
}

// both asks the KAS route (the person's token) and the catalog route (the
// node's claims chain, and the person's token inside a chain) and requires
// that they all agree.
func both(t *testing.T, action string, claims map[string]any, fqns ...string) bool {
	t.Helper()
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{pepPatreonSource(), pepIdentityCore(), officialSource()}, nil)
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
	viaChainToken := permittedTo(t, pdp, "not-a-pep", action,
		chainIdentifier(claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: signCWT(t, claims)})), fqns...)
	require.Equal(t, viaToken, viaChainToken, "a token decides alike alone and in a chain")
	return viaToken
}

func TestFixed_EveryPersonReadsTheOfficialValue(t *testing.T) {
	assert.True(t, both(t, "read", accountClaims(viewerAccount), officialValue), "a new viewer with no entitlements")
	assert.True(t, both(t, "read", accountClaims(officialAccount, publishValue), officialValue), "the official account")
}

func TestFixed_OnlyTheOfficialAccountPublishes(t *testing.T) {
	assert.True(t, both(t, "publish", accountClaims(officialAccount, publishValue), officialValue))
	assert.False(t, both(t, "publish", accountClaims(officialAccount), officialValue),
		"without the arkavo-creator publish entitlement")
	assert.False(t, both(t, "publish", accountClaims(viewerAccount, publishValue), officialValue),
		"another creator")
}

// A value in a token never grants: the fixed source reads no claim, and as
// the definition's one owner it is the only grantor.
func TestFixed_TokenBorneOfficialValueGrantsNothing(t *testing.T) {
	ownOfficial := officialDef + "/value/" + viewerAccount
	claims := accountClaims(viewerAccount, publishValue, officialValue, ownOfficial)
	assert.False(t, both(t, "read", claims, ownOfficial), "an unconfigured official value")
	assert.False(t, both(t, "publish", claims, officialValue), "publish on the configured value")
	assert.False(t, both(t, "publish", claims, ownOfficial), "publish on its own value")
}

func TestFixed_NoAccountNoGrant(t *testing.T) {
	claims := accountClaims(viewerAccount)
	delete(claims, "arkavo_account_id")
	assert.False(t, both(t, "read", claims, officialValue))
}

func TestFixed_UntrustedChainGetsNothing(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}), []configuredSource{officialSource()}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	id := chainIdentifier(claimsEntity(t, "e0", map[string]any{
		"iss": testIssuer, "sub": viewerAccount, "arkavo_account_id": viewerAccount,
	}))
	assert.False(t, permittedTo(t, pdp, "not-a-pep", "read", id, officialValue))
}

func TestValidate_Fixed(t *testing.T) {
	withFixed := func(mod func(*SourceConfig)) error {
		c := validConfig()
		sc := SourceConfig{
			ID: "official", Type: typeFixed, Issuer: testIssuer,
			Grants: []string{officialDef}, Actions: []string{"read", "publish"},
			Options: map[string]any{"values": []any{officialAccount}, "publishers": []any{officialAccount}},
		}
		if mod != nil {
			mod(&sc)
		}
		c.Sources = append(c.Sources, sc)
		return c.Validate()
	}
	require.NoError(t, withFixed(nil))
	require.NoError(t, withFixed(func(sc *SourceConfig) {
		sc.Actions = nil
		sc.Options = map[string]any{"values": []any{"none", "nudity"}}
	}), "read-only, values that are not accounts (content categories)")

	for name, tc := range map[string]struct {
		mod  func(*SourceConfig)
		want string
	}{
		"no values":           {func(sc *SourceConfig) { sc.Options["values"] = []any{} }, "at least one value"},
		"uppercase value":     {func(sc *SourceConfig) { sc.Options["values"] = []any{"ABC"} }, "lowercase"},
		"duplicate value":     {func(sc *SourceConfig) { sc.Options["values"] = []any{officialAccount, officialAccount} }, "duplicate"},
		"value with slash":    {func(sc *SourceConfig) { sc.Options["values"] = []any{"a/b"} }, "single attribute value"},
		"two definitions":     {func(sc *SourceConfig) { sc.Grants = append(sc.Grants, "https://arkavo.net/attr/other") }, "exactly one definition"},
		"publish, no one":     {func(sc *SourceConfig) { delete(sc.Options, "publishers") }, "exactly when it names publishers"},
		"publishers, no verb": {func(sc *SourceConfig) { sc.Actions = []string{"read"} }, "exactly when it names publishers"},
		"publisher not value": {func(sc *SourceConfig) { sc.Options["publishers"] = []any{viewerAccount} }, "not one of the source's values"},
		"publisher not uuid": {func(sc *SourceConfig) {
			sc.Options["values"] = []any{"arkavo"}
			sc.Options["publishers"] = []any{"arkavo"}
		}, "not a lowercase account ID"},
		"no read":           {func(sc *SourceConfig) { sc.Actions = []string{"publish"} }, "must include read"},
		"other action":      {func(sc *SourceConfig) { sc.Actions = []string{"read", "publish", "delete"} }, "grants only"},
		"agents":            {func(sc *SourceConfig) { sc.Subjects = []source.Kind{source.KindAgent} }, "serves only"},
		"unknown option":    {func(sc *SourceConfig) { sc.Options["claim"] = "x" }, "invalid keys"},
		"shared definition": {func(sc *SourceConfig) { sc.Grants = []string{"https://patreon.arkavo.com/attr/campaign"} }, "one source owns a definition"},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, withFixed(tc.mod), tc.want)
		})
	}
}
