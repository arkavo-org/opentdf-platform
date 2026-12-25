package composite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/purchasestatus"
	"github.com/opentdf/platform/service/logger"
)

// purchaseDefinition is the attribute sold content is sealed to: one value
// per creator, purchase/value/<creator account id> (opentdf-platform#78).
// The purchase source owns it, and the publishing_status constraint strips
// publish from its values.
const purchaseDefinition = "https://arkavo.net/attr/purchase"

// accountIDPattern is a canonical UUID, either case. Anything else, a "/"
// above all, could name a different value FQN.
var accountIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

const (
	// maxPurchaseLookups bounds the identity calls one decision makes; the
	// requested resources are the caller's to choose.
	maxPurchaseLookups = 16
	// lookupMargin is kept from the resolver's deadline, so the source still
	// answers with the own value when identity is slow.
	lookupMargin = 25 * time.Millisecond
)

// purchaseLookup answers until when buyer may read creator's sold content; any
// error grants nothing. *purchasestatus.Client is one.
type purchaseLookup interface {
	Lookup(ctx context.Context, buyer, creator string) (time.Time, error)
}

// loggedLookup logs each lookup that got no answer. The decision itself only
// says "unavailable", so this line is where identity's status shows. The
// client's errors name no account, token or secret.
type loggedLookup struct {
	purchaseLookup
	log *logger.Logger
}

func (l loggedLookup) Lookup(ctx context.Context, buyer, creator string) (time.Time, error) {
	until, err := l.purchaseLookup.Lookup(ctx, buyer, creator)
	if err != nil && !errors.Is(err, purchasestatus.ErrNoPurchase) {
		l.log.WarnContext(ctx, "composite: purchase lookup failed; it grants nothing", slog.Any("error", err))
	}
	return until, err
}

// newPurchaseLookup returns the lookup cfg describes, or nil when it is unset.
func newPurchaseLookup(cfg purchasestatus.Config, log *logger.Logger) (purchaseLookup, error) {
	if !cfg.Enabled() {
		return nil, nil //nolint:nilnil // an unset lookup is not an error
	}
	client, err := purchasestatus.New(cfg)
	if err != nil {
		return nil, fmt.Errorf("purchase_lookup: %w", err)
	}
	return loggedLookup{client, log}, nil
}

// purchaseSource grants a person their own value of its definition. As the
// purchase source it owns the purchase definition
// (the own-account rule, by which a creator opens and publishes what they
// sell) and, with a lookup, read on each requested value whose creator the
// person has bought access to.
type purchaseSource struct {
	definition string
	lookup     purchaseLookup
}

// newPurchaseSource returns the purchase source, or with a nil lookup an
// own-account source: only the own value of definition (e.g.
// creator/value/<account id>, read and publish, opentdf-platform#78).
func newPurchaseSource(definition string, lookup purchaseLookup) source.Source {
	key, _ := definitionKey(definition)
	return &purchaseSource{definition: key, lookup: lookup}
}

// Resolve serves a person whose claims are trusted and carry a canonical UUID
// account ID; anyone else gets nothing. It grants
// <definition>/value/<account id, lowercased> with no actions, so the
// resolver gives it the source's configured ones, and, for each other value
// of the definition among the requested resources, read until the lookup's
// answer lapses. A failed or slow lookup grants nothing for that creator and
// never fails the source. Identity's no is reported Refused and anything else
// that is not a yes Unanswered, so a deny can say which (denyreason).
func (s *purchaseSource) Resolve(ctx context.Context, subject source.Subject, q source.Query) (source.Resolution, error) {
	if subject.Kind != source.KindPerson || subject.Trust == source.TrustNone ||
		!accountIDPattern.MatchString(subject.AccountID) {
		return source.Resolution{Outcome: source.OutcomeNotApplicable}, nil
	}
	own := strings.ToLower(subject.AccountID)
	res := source.Resolution{Grants: []source.Grant{{FQN: s.valueFQN(own)}}, Outcome: source.OutcomeComplete}
	if s.lookup != nil {
		creators, overflow := s.creators(own, q.Resources)
		s.bought(ctx, own, creators, &res)
		for _, c := range overflow {
			res.Unanswered = append(res.Unanswered, s.valueFQN(c))
		}
	}
	return res, nil
}

func (s *purchaseSource) valueFQN(account string) string {
	return s.definition + "/value/" + account
}

// creators returns the distinct creator account IDs of the requested values
// of the definition, other than own, at most maxPurchaseLookups of them, and
// those past the cap, which are not looked up. requestedFQNs has lowercased
// them.
func (s *purchaseSource) creators(own string, resources []string) ([]string, []string) {
	var out, overflow []string
	for _, raw := range resources {
		fqn, ok := source.ParseFQN(raw)
		if !ok || fqn.DefinitionFQN() != s.definition || fqn.Value == own ||
			!accountIDPattern.MatchString(fqn.Value) || slices.Contains(out, fqn.Value) ||
			slices.Contains(overflow, fqn.Value) {
			continue
		}
		if len(out) == maxPurchaseLookups {
			overflow = append(overflow, fqn.Value)
			continue
		}
		out = append(out, fqn.Value)
	}
	return out, overflow
}

// bought looks every creator up at once, under the caller's deadline less
// lookupMargin, and adds to res a read grant for each yes, each no to
// Refused and every other answer, or none by the deadline, to Unanswered.
func (s *purchaseSource) bought(ctx context.Context, buyer string, creators []string, res *source.Resolution) {
	if len(creators) == 0 {
		return
	}
	if deadline, ok := ctx.Deadline(); ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithDeadline(ctx, deadline.Add(-lookupMargin))
		defer cancel()
	}
	untils := make([]time.Time, len(creators))
	errs := make([]error, len(creators))
	var wg sync.WaitGroup
	for i, creator := range creators {
		wg.Go(func() {
			untils[i], errs[i] = s.lookup.Lookup(ctx, buyer, creator)
		})
	}
	// Answers that arrive after the deadline are not waited for.
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-ctx.Done():
		for _, creator := range creators {
			res.Unanswered = append(res.Unanswered, s.valueFQN(creator))
		}
		return
	}
	for i, creator := range creators {
		fqn := s.valueFQN(creator)
		switch {
		case errs[i] == nil && !untils[i].IsZero():
			res.Grants = append(res.Grants, source.Grant{FQN: fqn, Actions: []string{defaultAction}, ExpiresAt: untils[i]})
		case errors.Is(errs[i], purchasestatus.ErrNoPurchase):
			res.Refused = append(res.Refused, fqn)
		default:
			res.Unanswered = append(res.Unanswered, fqn)
		}
	}
}
