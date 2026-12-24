package composite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/chaindevice"
)

// subjectTokenEntity resolves the claims entity id that carries token under
// chaindevice.SubjectTokenClaim: the token of the person the chain is about,
// as the person presented it to the PEP. It is verified with its issuer's
// verifier and resolved as on the token route, whoever the caller, since its
// signature is what is trusted. Anything but a verified person's token gives
// evidence with no grants and no identity, so no device binds to it either.
func (s *Service) subjectTokenEntity(ctx context.Context, id string, token any, q source.Query) evidence {
	ev, err := s.resolvePersonToken(ctx, token, q)
	if err != nil {
		// Never log the token itself.
		s.logger.WarnContext(
			ctx, "composite: subject token is not a verified person's token; it gets no grants",
			slog.String("entity_id", id),
			slog.Any("error", err),
		)
		return evidence{}
	}
	return ev
}

// resolvePersonToken resolves the person of token when it is a string that
// verifyToken accepts and KindOf judges a person's.
func (s *Service) resolvePersonToken(ctx context.Context, token any, q source.Query) (evidence, error) {
	raw, isString := token.(string)
	if !isString {
		return evidence{}, fmt.Errorf("%s is %T, not a string", chaindevice.SubjectTokenClaim, token)
	}
	claims, exp, err := s.verifyToken(ctx, raw)
	if err != nil {
		return evidence{}, err
	}
	if source.KindOf(claims) != source.KindPerson {
		return evidence{}, errors.New("the token is not a person's")
	}
	accountID, _ := claims[claimAccountID].(string)
	return s.resolveSubject(ctx, source.Subject{
		Claims:    claims,
		AccountID: accountID,
		Trust:     source.TrustVerified,
	}, q, exp), nil
}
