package composite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/logger"
)

const (
	typeModeratorReview = "moderator-review"

	// moderationDefinition holds what reports to moderators are sealed to. A
	// moderator-review source owns it and grants its one value.
	moderationDefinition = "https://arkavo.net/attr/moderation"
	moderationReport     = moderationDefinition + "/value/report"

	// moderatorRole in arkavo_roles, exactly. Identity alone grants it.
	claimRoles    = "arkavo_roles"
	moderatorRole = "moderator"
)

// reviewLookup returns the lowercased attribute value FQNs a report under
// review names, each with a report's id, and until when to rely on it.
// *publishingstatus.Client is one.
type reviewLookup interface {
	OpenReviews(ctx context.Context) (map[string]string, time.Time, error)
}

// reviewSource grants a moderator read on the notes of reports, and on each
// requested value of its other definitions that a report under review names,
// for as long as the lookup's answer holds. It never grants publish.
type reviewSource struct {
	definitions map[string]bool
	lookup      reviewLookup
	logger      *logger.Logger
}

// newReviewSource returns the moderator-review source for definitions, the
// moderation definition included.
func newReviewSource(definitions []string, lookup reviewLookup, log *logger.Logger) source.Source {
	defs := map[string]bool{}
	for _, d := range definitions {
		if key, ok := definitionKey(d); ok && key != moderationDefinition {
			defs[key] = true
		}
	}
	return &reviewSource{definitions: defs, lookup: lookup, logger: log}
}

// Resolve serves a person whose verified token names the moderator role, never
// one a PEP only describes. arks is asked only when a requested value could be
// granted.
func (s *reviewSource) Resolve(ctx context.Context, subject source.Subject, q source.Query) (source.Resolution, error) {
	if subject.Kind != source.KindPerson || subject.Trust != source.TrustVerified ||
		!accountIDPattern.MatchString(subject.AccountID) ||
		!slices.Contains(stringList(subject.Claims[claimRoles]), moderatorRole) {
		return source.Resolution{Outcome: source.OutcomeNotApplicable}, nil
	}
	res := source.Resolution{
		Grants:  []source.Grant{{FQN: moderationReport, Actions: []string{defaultAction}}},
		Outcome: source.OutcomeComplete,
	}
	wanted := s.wanted(q.Resources)
	if len(wanted) == 0 {
		return res, nil
	}
	open, until, err := s.lookup.OpenReviews(ctx)
	if err != nil {
		// The notes stay readable; the values are unanswered, not refused.
		s.logger.WarnContext(ctx, "composite: open reviews unavailable; no review access", slog.Any("error", err))
		res.Unanswered = wanted
		return res, nil
	}
	clientID, _ := callerClientID(ctx, nil)
	for _, fqn := range wanted {
		report, ok := open[fqn]
		if !ok {
			continue
		}
		res.Grants = append(res.Grants, source.Grant{FQN: fqn, Actions: []string{defaultAction}, ExpiresAt: until})
		s.logger.InfoContext(
			ctx, "composite: moderator review access granted",
			slog.String("account_id", subject.AccountID),
			slog.String("fqn", fqn),
			slog.String("report_id", report),
			slog.String("client_id", clientID),
			slog.String("route", q.Route),
		)
	}
	return res, nil
}

// wanted returns the distinct requested values of the source's definitions
// other than moderation, lowercased.
func (s *reviewSource) wanted(resources []string) []string {
	var out []string
	for _, raw := range resources {
		fqn, ok := source.ParseFQN(raw)
		if !ok || !s.definitions[fqn.DefinitionFQN()] {
			continue
		}
		if key := fqn.String(); !slices.Contains(out, key) {
			out = append(out, key)
		}
	}
	return out
}

// validateReview checks a moderator-review source: it owns the moderation
// definition, only reads, serves persons, reads the role from verified tokens
// alone and takes no options.
func (sc SourceConfig) validateReview(owned map[string]bool) error {
	if !owned[moderationDefinition] {
		return fmt.Errorf("a %s source's grants must include %s", typeModeratorReview, moderationDefinition)
	}
	// Whoever holds that definition's publish value may publish, so it comes
	// from its own source alone.
	if owned[publishingDefinition] {
		return fmt.Errorf("a %s source cannot grant %s", typeModeratorReview, publishingDefinition)
	}
	if err := rejectUnknownOptions(sc.Options); err != nil {
		return err
	}
	if sc.PEPAssertable {
		return fmt.Errorf("a %s source reads only verified tokens: pep_assertable must be unset", typeModeratorReview)
	}
	if sc.PropertiesKey != "" {
		return fmt.Errorf("a %s source has no properties: properties_key must be unset", typeModeratorReview)
	}
	for _, a := range sc.Actions {
		if a != defaultAction {
			return fmt.Errorf("a %s source grants only %s, not %q", typeModeratorReview, defaultAction, a)
		}
	}
	for _, k := range sc.Subjects {
		if k != source.KindPerson {
			return fmt.Errorf("a %s source serves only %s subjects, not %q", typeModeratorReview, source.KindPerson, k)
		}
	}
	return nil
}

var errReviewNeedsArks = errors.New("a " + typeModeratorReview + " source needs constraints.publishing_status, whose arks connection it uses")
