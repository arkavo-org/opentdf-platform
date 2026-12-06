package composite

import (
	"context"
	"regexp"
	"strings"

	"github.com/opentdf/platform/service/entityresolution/source"
)

// purchaseDefinition is the attribute sold content is sealed to: one value
// per creator, purchase/value/<creator account id> (opentdf-platform#78).
// The purchase source owns it, and the publishing_status constraint strips
// publish from its values.
const purchaseDefinition = "https://arkavo.net/attr/purchase"

// accountIDPattern is a canonical UUID, either case. Anything else, a "/"
// above all, could name a different value FQN.
var accountIDPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

// purchaseSource grants a person their own value of the purchase
// definition: the own-account rule, by which a creator opens and publishes
// what they sell. Buyers' values are not granted here yet.
type purchaseSource struct {
	definition string
}

func newPurchaseSource(definition string) source.Source {
	key, _ := definitionKey(definition)
	return &purchaseSource{definition: key}
}

// Resolve grants <definition>/value/<account id, lowercased> to a person
// whose claims are trusted and carry a canonical UUID account ID. Its grant
// carries no actions; the resolver gives it the source's configured ones. It
// never fails: there is no I/O.
func (s *purchaseSource) Resolve(_ context.Context, subject source.Subject, _ source.Query) (source.Resolution, error) {
	if subject.Kind != source.KindPerson || subject.Trust == source.TrustNone ||
		!accountIDPattern.MatchString(subject.AccountID) {
		return source.Resolution{Outcome: source.OutcomeNotApplicable}, nil
	}
	fqn := s.definition + "/value/" + strings.ToLower(subject.AccountID)
	return source.Resolution{Grants: []source.Grant{{FQN: fqn}}, Outcome: source.OutcomeComplete}, nil
}
