package composite

import (
	"context"
	"errors"
	"log/slog"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/opentdf/platform/service/logger"
)

// identitySource resolves a person from the claims identity's GET /entities
// gives for the person's account, by handing them to the source that reads
// such claims (inner). It is the patreon-identity source over the Patreon
// logic and the identity-claims source over the token-claims logic.
//
// It never reads a person's token: a person whose lookup fails with no
// answer young enough to serve stale gets nothing from it.
//
// Only a person with an account UUID is one identity can be asked about. An
// agent's arkavo_account_id is its owner's, so asking by it would hand the
// agent its owner's claims, and a service client's is "client:<id>". What
// such a subject gets depends on the source type; see unaskedFromToken.
type identitySource struct {
	inner  source.Source
	looker identityentities.Looker
	// id and typ name the source in logs: its configured id and its type.
	id, typ string
	// unaskedFromToken says what a subject identity is not asked about
	// gets. Set (identity-claims), it is resolved from its own token, which
	// is where an agent's delegated entitlements are. Unset
	// (patreon-identity), it is resolved as one with no claims: nothing in
	// its token grants.
	unaskedFromToken bool
	log              *logger.Logger
}

func newIdentitySource(inner source.Source, looker identityentities.Looker, id, typ string, unaskedFromToken bool, log *logger.Logger) *identitySource {
	return &identitySource{inner: inner, looker: looker, id: id, typ: typ, unaskedFromToken: unaskedFromToken, log: log}
}

// Resolve implements source.Source.
func (s *identitySource) Resolve(ctx context.Context, subj source.Subject, q source.Query) (source.Resolution, error) {
	if subj.Kind != source.KindPerson || !identityentities.ValidAccountID(subj.AccountID) {
		if s.unaskedFromToken {
			return s.inner.Resolve(ctx, subj, q)
		}
		// The subject still gets the view infer_unknown_as_free gives a
		// subject with no Patreon data, as under patreon-token.
		return s.inner.Resolve(ctx, fromIdentity(subj, identityentities.Answer{}), q)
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
			slog.String("source_type", s.typ),
			slog.String("account_id", subj.AccountID),
			slog.Time("fetched_at", answer.FetchedAt),
		)
	}
	return s.inner.Resolve(ctx, fromIdentity(subj, answer), q)
}

// fromIdentity is subj with identity's claims for it. An account identity
// does not know has no claims, so the inner source sees none.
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
func (s *identitySource) logLookupFailure(ctx context.Context, account string, err error) {
	var lookupErr *identityentities.Error
	if errors.As(err, &lookupErr) && lookupErr.Misconfiguration() {
		s.log.WarnContext(
			ctx, "composite: identity lookup failed",
			slog.String("source_id", s.id),
			slog.String("source_type", s.typ),
			slog.String("reason", lookupErr.Reason),
		)
		return
	}
	s.log.DebugContext(
		ctx, "composite: identity lookup failed",
		slog.String("source_id", s.id),
		slog.String("source_type", s.typ),
		slog.String("account_id", account),
		slog.Any("error", err),
	)
}
