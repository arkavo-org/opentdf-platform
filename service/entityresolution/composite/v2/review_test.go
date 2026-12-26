package composite

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	moderatorAccount = "00000000-0000-0000-0000-00000000d0d0"
	reportedCreator  = purchaseDef + "/value/" + creatorAccount
	otherCreator     = purchaseDef + "/value/" + viewerAccount
)

type fakeReviews struct {
	open  map[string]string
	err   error
	calls int
}

func (f *fakeReviews) OpenReviews(context.Context) (map[string]string, time.Time, error) {
	f.calls++
	return f.open, time.Now().Add(5 * time.Second), f.err
}

func reviewConfig() SourceConfig {
	return SourceConfig{
		ID: "moderator-review", Type: typeModeratorReview, Issuer: testIssuer,
		Grants:   []string{moderationDefinition, purchaseDef},
		Actions:  []string{"read"},
		Subjects: []source.Kind{source.KindPerson},
	}
}

func reviewConfigured(lookup reviewLookup) configuredSource {
	sc := reviewConfig()
	return sourceOf(sc, newReviewSource(sc.Grants, lookup, logger.CreateTestLogger()))
}

func moderatorClaims(roles ...any) map[string]any {
	c := accountClaims(moderatorAccount)
	c["arkavo_roles"] = roles
	return c
}

// reviewEvidence resolves the claims on the token route, the one KAS rewrap
// and arks's FairPlay decision both use.
func reviewEvidence(t *testing.T, lookup reviewLookup, claims map[string]any, resources ...string) evidence {
	t.Helper()
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{purchaseConfigured(), reviewConfigured(lookup)}, nil)
	return svc.resolveToken(t.Context(), signCWT(t, claims), source.Query{Action: "read", Resources: resources})
}

func TestReview_ModeratorReadsWhatAReportNames(t *testing.T) {
	lookup := &fakeReviews{open: map[string]string{reportedCreator: "r-1"}}
	ev := reviewEvidence(t, lookup, moderatorClaims("user", "moderator"), reportedCreator, otherCreator, moderationReport)
	g, ok := grantOf(ev, reportedCreator)
	require.True(t, ok)
	assert.Equal(t, []string{"read"}, g.Actions)
	assert.NotZero(t, g.Exp, "the grant lapses with the answer")
	assert.Less(t, g.Exp, ev.Exp)
	_, ok = grantOf(ev, otherCreator)
	assert.False(t, ok, "no report names it")
	_, ok = grantOf(ev, moderationReport)
	assert.True(t, ok, "notes")
}

func TestReview_OnlyTheVerifiedRole(t *testing.T) {
	for name, claims := range map[string]map[string]any{
		"no roles":   accountClaims(moderatorAccount),
		"user":       moderatorClaims("user"),
		"other case": moderatorClaims("Moderator"),
		"longer":     moderatorClaims("moderator-x"),
	} {
		t.Run(name, func(t *testing.T) {
			lookup := &fakeReviews{open: map[string]string{reportedCreator: "r-1"}}
			ev := reviewEvidence(t, lookup, claims, reportedCreator, moderationReport)
			_, ok := grantOf(ev, reportedCreator)
			assert.False(t, ok)
			_, ok = grantOf(ev, moderationReport)
			assert.False(t, ok)
			assert.Zero(t, lookup.calls, "arks is asked only for a moderator")
		})
	}
}

// The role opens nothing on an agent's or another issuer's token. On a
// DeviceCheck token it does, since the token route resolves the person of one.
func TestReview_AgentsAndOtherIssuers(t *testing.T) {
	agent := moderatorClaims("moderator")
	agent["arkavo_swarm"] = map[string]any{"swarm_id": "s"}
	otherIssuer := moderatorClaims("moderator")
	otherIssuer["iss"] = "https://identity.example"
	device := moderatorClaims("moderator")
	device["aud"] = []any{source.DeviceCheckAudience, platformAudience}
	for name, tc := range map[string]struct {
		claims map[string]any
		want   bool
	}{"agent": {agent, false}, "other issuer": {otherIssuer, false}, "device": {device, true}} {
		t.Run(name, func(t *testing.T) {
			lookup := &fakeReviews{open: map[string]string{reportedCreator: "r-1"}}
			ev := reviewEvidence(t, lookup, tc.claims, reportedCreator, moderationReport)
			for _, fqn := range []string{reportedCreator, moderationReport} {
				_, ok := grantOf(ev, fqn)
				assert.Equal(t, tc.want, ok, fqn)
			}
		})
	}
}

// A role that a PEP states in a claims chain opens nothing, even from an
// allowlisted caller and with a source built as pep_assertable.
func TestReview_NeverAPEPsWord(t *testing.T) {
	sc := reviewConfig()
	sc.PEPAssertable = true
	for _, trust := range []source.Trust{source.TrustPEP, source.TrustNone} {
		lookup := &fakeReviews{open: map[string]string{reportedCreator: "r-1"}}
		svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
			[]configuredSource{sourceOf(sc, newReviewSource(sc.Grants, lookup, logger.CreateTestLogger()))}, nil)
		ev := svc.resolveSubject(t.Context(), source.Subject{
			Claims: moderatorClaims("moderator"), AccountID: moderatorAccount, Trust: trust,
		}, source.Query{Action: "read", Resources: []string{reportedCreator, moderationReport}}, time.Now().Add(time.Minute))
		_, ok := grantOf(ev, reportedCreator)
		assert.False(t, ok)
		_, ok = grantOf(ev, moderationReport)
		assert.False(t, ok)
		assert.Zero(t, lookup.calls)
	}
}

func TestReview_LookupFailureKeepsNotesOnly(t *testing.T) {
	lookup := &fakeReviews{err: errors.New("down")}
	ev := reviewEvidence(t, lookup, moderatorClaims("moderator"), reportedCreator)
	_, ok := grantOf(ev, reportedCreator)
	assert.False(t, ok)
	_, ok = grantOf(ev, moderationReport)
	assert.True(t, ok)
	require.NotNil(t, ev.Notes)
	assert.Contains(t, ev.Notes.Unanswered, reportedCreator)
}

func TestReview_NoLookupForNotesAlone(t *testing.T) {
	lookup := &fakeReviews{}
	reviewEvidence(t, lookup, moderatorClaims("moderator"), moderationReport)
	assert.Zero(t, lookup.calls)
}

func TestValidate_Review(t *testing.T) {
	check := func(mod func(*Config, *SourceConfig)) error {
		c := validConfig()
		c.Constraints.PublishingStatus = publishingstatus.Config{
			URL: "https://platform.example.com", IdentityURL: "https://identity.example.com",
			ClientID: "c", ClientSecret: "s",
		}
		c.Sources = append(c.Sources, purchaseSourceConfig())
		sc := reviewConfig()
		if mod != nil {
			mod(&c, &sc)
		}
		c.Sources = append(c.Sources, sc)
		return c.Validate()
	}
	require.NoError(t, check(nil), "it grants beside the purchase source")
	for name, tc := range map[string]struct {
		mod  func(*Config, *SourceConfig)
		want string
	}{
		"no arks":       {func(c *Config, _ *SourceConfig) { c.Constraints = ConstraintsConfig{} }, "needs constraints.publishing_status"},
		"no moderation": {func(_ *Config, sc *SourceConfig) { sc.Grants = []string{purchaseDef} }, "must include"},
		"publish":       {func(_ *Config, sc *SourceConfig) { sc.Actions = []string{"read", "publish"} }, "grants only read"},
		"agents":        {func(_ *Config, sc *SourceConfig) { sc.Subjects = []source.Kind{source.KindAgent} }, "serves only"},
		"a PEP's word":  {func(_ *Config, sc *SourceConfig) { sc.PEPAssertable = true }, "pep_assertable must be unset"},
		"an option":     {func(_ *Config, sc *SourceConfig) { sc.Options = map[string]any{"x": 1} }, "unknown option"},
		"the creator entitlement": {func(_ *Config, sc *SourceConfig) {
			sc.Grants = append(sc.Grants, "https://Patreon.arkavo.com/attr/arkavo-creator")
		}, "cannot grant " + publishingDefinition},
		"second owner": {func(c *Config, _ *SourceConfig) {
			c.Sources = append(c.Sources, SourceConfig{
				ID: "other", Type: typeFixed, Issuer: testIssuer, Grants: []string{moderationDefinition},
				Options: map[string]any{"values": []any{"report"}},
			})
		}, "one source owns a definition"},
	} {
		t.Run(name, func(t *testing.T) {
			require.ErrorContains(t, check(tc.mod), tc.want)
		})
	}
}
