package composite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	arkavo "github.com/opentdf/platform/service/entityresolution/arkavo/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/logger/audit"
)

// Constraints only remove grants.

// withheldAgent reports whether the agent gate refuses subj: an agent marker
// with no agent profile, no key-bound cnf, no agent_status configured, or an
// agent its status service does not find eligible. A subject with no agent
// marker is never checked. Every refusal is logged.
func (s *Service) withheldAgent(ctx context.Context, subj source.Subject) bool {
	agent, err := arkavo.AgentDenial(ctx, s.agentStatus, subj.Claims, claimAccountID)
	if err == nil {
		return false
	}
	arkavo.LogAgentDenial(ctx, s.logger, agent, err)
	return true
}

const (
	// publishingDefinition is the attribute definition a suspended creator
	// loses every value of. Matched by parsed definition, so
	// arkavo-creator-pro and the per-creator attributes are untouched.
	publishingDefinition = "https://patreon.arkavo.com/attr/arkavo-creator"
	// publishingConstraint names the constraint in logs and audit events.
	publishingConstraint = "publishing_status"

	reasonPublishingCheckerPanicked = "publishing status checker panicked"
	publishingWithheldMsg           = "composite: publishing grants withheld"
)

// creatorPublishValue is the publish entitlement identity mints for a
// creator. A source that grants every person their own value grants publish
// on it only to a subject holding this (requireCreatorForOwnPublish).
const creatorPublishValue = publishingDefinition + "/value/" + actionPublish

// requireCreatorForOwnPublish strips publish from every grant an own-value
// source contributed to, in whatever order the sources are listed, unless
// grants hold creatorPublishValue: a viewer holds no publishing grant, and the
// publishing_status constraint never asks arks about one. A creator publishing
// needs the entitlement anyway.
func requireCreatorForOwnPublish(grants map[string]*sealedGrant) {
	if _, creator := grants[creatorPublishValue]; creator {
		return
	}
	for key, g := range grants {
		if !g.ownValue || !slices.Contains(g.Actions, actionPublish) {
			continue
		}
		g.Actions = slices.DeleteFunc(g.Actions, func(a string) bool { return a == actionPublish })
		if len(g.Actions) == 0 {
			delete(grants, key)
		}
	}
}

// publishingGrant reports whether g is one the publishing_status constraint
// guards: any value of publishingDefinition, and any other grant carrying
// publish (a creator publishing a catalog under their own purchase, creator
// or campaign value).
func publishingGrant(g sealedGrant) bool {
	fqn, ok := source.ParseFQN(g.FQN)
	if ok && fqn.DefinitionFQN() == publishingDefinition {
		return true
	}
	return slices.Contains(g.Actions, actionPublish)
}

// withholdSuspendedPublishing withholds every publishing grant (see
// publishingGrant) when subj holds one and arks does not answer that its sub
// is not suspended: a publishingDefinition value is dropped, any other grant
// loses publish and keeps its other actions. Any failure to ask counts as a
// suspension. Other grants are never touched. Each withholding is logged and
// audited.
//
// arks is asked only when the decision's action is publish or unknown (empty,
// as for an entitlements listing). For any other named action the publishing
// grants are removed without asking: that decision cannot use them, and the
// sealed evidence must not carry a publish arks never cleared.
func (s *Service) withholdSuspendedPublishing(ctx context.Context, subj source.Subject, grants []sealedGrant, action string) []sealedGrant {
	if s.publishing == nil {
		return grants
	}
	var withheld []string
	for _, g := range grants {
		if publishingGrant(g) {
			withheld = append(withheld, g.FQN)
		}
	}
	if len(withheld) == 0 {
		return grants
	}
	if action != "" && !strings.EqualFold(action, actionPublish) {
		return withoutPublishing(grants)
	}
	sub, _ := subj.Claims["sub"].(string)
	err := checkPublishing(ctx, s.publishing, sub)
	if err == nil {
		s.logger.DebugContext(ctx, "composite: publishing status not suspended", slog.String("sub", sub))
		return grants
	}
	var denial *publishingstatus.DenialError
	if !errors.As(err, &denial) {
		denial = &publishingstatus.DenialError{Reason: publishingstatus.ReasonUnreachable, Subject: sub, Cause: err}
	} else if denial == nil {
		// A typed nil *DenialError: its fields and methods would panic.
		denial = &publishingstatus.DenialError{Reason: publishingstatus.ReasonUnreachable, Subject: sub, Cause: errors.New("checker returned a nil denial")}
	}

	attrs := []slog.Attr{
		slog.String("sub", sub),
		slog.String("reason", denial.Reason),
		slog.Int("withheld_count", len(withheld)),
		slog.String("since", denial.Since),
		slog.String("report_id", denial.ReportID),
	}
	if denial.Cause != nil {
		attrs = append(attrs, slog.String("cause", denial.Cause.Error()))
	}
	level := slog.LevelWarn
	// These withhold every creator until an operator fixes config (or, for a
	// panic, the code), so they are errors rather than per-creator warnings.
	switch denial.Reason {
	case publishingstatus.ReasonForbidden, publishingstatus.ReasonUnauthorized,
		publishingstatus.ReasonCredentialsRejected, reasonPublishingCheckerPanicked:
		level = slog.LevelError
	}
	s.logger.LogAttrs(ctx, level, publishingWithheldMsg, attrs...)
	s.logger.DebugContext(ctx, "composite: the withheld publishing grants", slog.Any("withheld", withheld))
	// The client already denies an empty sub without calling arks; the audit
	// event just needs a non-empty subject.
	auditSub := sub
	if auditSub == "" {
		auditSub = "(none)"
	}
	s.logger.Audit.EntitlementWithheld(ctx, audit.EntitlementWithheldEventParams{
		Constraint:    publishingConstraint,
		Subject:       auditSub,
		Reason:        denial.Reason,
		Since:         denial.Since,
		ReportID:      denial.ReportID,
		WithheldCount: len(withheld),
	})

	return withoutPublishing(grants)
}

// withoutPublishing drops every publishingDefinition value and removes publish
// from every other grant, keeping its other actions.
func withoutPublishing(grants []sealedGrant) []sealedGrant {
	kept := make([]sealedGrant, 0, len(grants))
	for _, g := range grants {
		if !publishingGrant(g) {
			kept = append(kept, g)
			continue
		}
		if fqn, ok := source.ParseFQN(g.FQN); ok && fqn.DefinitionFQN() == publishingDefinition {
			continue
		}
		g.Actions = slices.DeleteFunc(slices.Clone(g.Actions), func(a string) bool { return a == actionPublish })
		if len(g.Actions) > 0 {
			kept = append(kept, g)
		}
	}
	return kept
}

// checkPublishing runs the checker, turning a panic into a denial so a faulty
// checker withholds instead of failing the decision.
func checkPublishing(ctx context.Context, checker publishingstatus.Checker, sub string) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = &publishingstatus.DenialError{Reason: reasonPublishingCheckerPanicked, Subject: sub, Cause: fmt.Errorf("%v", r)}
		}
	}()
	return checker.Check(ctx, sub)
}
