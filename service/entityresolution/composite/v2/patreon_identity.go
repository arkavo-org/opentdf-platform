package composite

import (
	"context"
	"errors"
	"log/slog"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/opentdf/platform/service/logger"
)

// patreonIdentitySource grants a person's Patreon campaign and campaign-tier
// values, and the .patreon properties, the way the patreon-token source
// does, from the claims identity's GET /entities gives for the person's
// account. It reads nothing from the token: a person whose lookup fails with
// no answer young enough to serve stale gets nothing from it, and a subject
// identity is not asked about (an agent, a device, a service client) is
// resolved as one with no Patreon data.
type patreonIdentitySource struct {
	patreon source.Source
	looker  identityentities.Looker
	id      string // the configured source id, for logs
	log     *logger.Logger
}

func newPatreonIdentitySource(patreonSrc source.Source, looker identityentities.Looker, id string, log *logger.Logger) *patreonIdentitySource {
	return &patreonIdentitySource{patreon: patreonSrc, looker: looker, id: id, log: log}
}

// Resolve implements source.Source.
func (s *patreonIdentitySource) Resolve(ctx context.Context, subj source.Subject, q source.Query) (source.Resolution, error) {
	// Only a person's account is one identity can be asked about: a service
	// client's arkavo_account_id is "client:<id>".
	if subj.Kind != source.KindPerson || !identityentities.ValidAccountID(subj.AccountID) {
		// Nothing is read from the token, so no claim in it grants. The
		// subject still gets the view infer_unknown_as_free gives a subject
		// with no Patreon data, as under patreon-token.
		return s.patreon.Resolve(ctx, fromIdentity(subj, identityentities.Answer{}), q)
	}
	answer, err := s.looker.Lookup(ctx, subj.AccountID)
	if err != nil {
		s.logLookupFailure(ctx, subj.AccountID, err)
		return source.Resolution{Outcome: source.OutcomeUnavailable}, nil
	}
	if answer.Stale {
		s.log.DebugContext(
			ctx, "composite: serving a stale identity answer",
			slog.String("source_id", s.id),
			slog.String("source_type", typePatreonIdentity),
			slog.String("account_id", subj.AccountID),
			slog.Time("fetched_at", answer.FetchedAt),
		)
	}
	return s.patreon.Resolve(ctx, fromIdentity(subj, answer), q)
}

// fromIdentity is subj with identity's claims for it. An account identity
// does not know has no claims, so the patreon logic sees no membership.
func fromIdentity(subj source.Subject, answer identityentities.Answer) source.Subject {
	claims := answer.Claims
	if claims == nil {
		claims = map[string]any{}
	}
	return source.Subject{Claims: claims, Kind: subj.Kind, AccountID: subj.AccountID, Trust: subj.Trust}
}

// logLookupFailure logs a misconfiguration at WARN, since it fails every
// account, and an outage at DEBUG, since stale answers and failure_backoff
// already bound its effect.
func (s *patreonIdentitySource) logLookupFailure(ctx context.Context, account string, err error) {
	var lookupErr *identityentities.Error
	if errors.As(err, &lookupErr) && lookupErr.Misconfiguration() {
		s.log.WarnContext(
			ctx, "composite: identity lookup failed",
			slog.String("source_id", s.id),
			slog.String("source_type", typePatreonIdentity),
			slog.String("reason", lookupErr.Reason),
		)
		return
	}
	s.log.DebugContext(
		ctx, "composite: identity lookup failed",
		slog.String("source_id", s.id),
		slog.String("source_type", typePatreonIdentity),
		slog.String("account_id", account),
		slog.Any("error", err),
	)
}
