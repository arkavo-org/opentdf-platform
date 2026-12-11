// Package denyreason says why the PDP denied a person's read of a resource,
// so a viewer app can tell "subscribe to this creator" from every other
// denial (opentdf-platform#78, Arkavo fork). The entity resolver records
// what it could not answer and what identity refused under PropKey; the PDP
// combines that with the grants it decided on.
//
// The reason never grants and never explains more than its code: no
// campaign, tier or device rule is named, and a takedown, suspension or
// unknown attribute all read as Denied.
package denyreason

import (
	"strings"

	"google.golang.org/protobuf/types/known/structpb"
)

// The reasons, in precedence order: the first that applies wins.
const (
	// Unavailable: a source could not answer for a value the resource needs.
	// Retry; never offer to subscribe.
	Unavailable = "unavailable"
	// Denied: anything else, including several unmet attribute axes.
	Denied = "denied"
	// Device: the person held the value but device rules dropped it.
	Device = "device"
	// OwnerOnly: the resource needs another account's creator value.
	OwnerOnly = "owner_only"
	// PatreonMembership: the resource needs a Patreon campaign or tier.
	PatreonMembership = "patreon_membership"
	// SubscriptionAvailable: the resource needs only purchase/value/<C>, and
	// identity answered that this person holds no live purchase of C.
	SubscriptionAvailable = "subscription_available"
)

// The attribute definitions the reasons know. Campaign and campaign-tier are
// one axis.
const (
	creatorDefinition      = "https://arkavo.net/attr/creator"
	purchaseDefinition     = "https://arkavo.net/attr/purchase"
	campaignDefinition     = "https://patreon.arkavo.com/attr/campaign"
	campaignTierDefinition = "https://patreon.arkavo.com/attr/campaign-tier"
)

// ReadAction is the only action a reason is given for.
const ReadAction = "read"

// Input is one denied resource as the PDP decided it.
type Input struct {
	// Notes are what the entity resolver recorded for the subject.
	Notes Notes
	// Values are the resource's attribute value FQNs.
	Values []string
	// Entitled reports whether the subject held fqn after device narrowing.
	Entitled func(fqn string) bool
	// DeviceDropped holds the value FQNs device rules removed.
	DeviceDropped map[string]string
}

// Reason returns the reason for a denied read, "" for a subject that is not
// a person (no reason is given to agents, devices or untrusted subjects).
func Reason(in Input) string {
	if !in.Notes.Person {
		return ""
	}
	var unmet []string
	axes := map[string]bool{}
	for _, v := range in.Values {
		v = strings.ToLower(v)
		if in.Entitled != nil && in.Entitled(v) {
			continue
		}
		unmet = append(unmet, v)
		axes[axis(v)] = true
	}
	// Met by every value yet denied: a rule or obligation we don't explain.
	if len(unmet) == 0 {
		return Denied
	}
	for _, v := range unmet {
		if in.Notes.unanswered(v) {
			return Unavailable
		}
	}
	if len(axes) != 1 {
		return Denied
	}
	for _, v := range unmet {
		if _, dropped := in.DeviceDropped[v]; dropped {
			return Device
		}
	}
	switch axis(unmet[0]) {
	case creatorDefinition:
		return OwnerOnly
	case campaignDefinition:
		return PatreonMembership
	case purchaseDefinition:
		if len(unmet) == 1 && in.Notes.refused(unmet[0]) {
			return SubscriptionAvailable
		}
	}
	return Denied
}

// axis is the definition FQN of a value FQN, campaign-tier read as campaign;
// "" when v is not a value FQN.
func axis(v string) string {
	i := strings.Index(v, "/value/")
	if i < 0 {
		return ""
	}
	def := v[:i]
	if def == campaignTierDefinition {
		return campaignDefinition
	}
	return def
}

// PropKey is the representation property the notes travel under. The
// composite resolver reserves it.
const PropKey = "arkavo_reason_notes"

// Notes are what the entity resolver knows that the grants don't say.
//
// Notes are sealed into ERS evidence as JSON. The tags keep the field names
// that evidence already carries.
type Notes struct {
	// Person: a trusted person subject, the only kind given a reason.
	Person bool `json:"Person"`
	// Refused: value FQNs a source was asked about and answered no for
	// (identity's 404 for a purchase).
	Refused []string `json:"Refused"`
	// Unanswered: value FQNs a source could not answer for.
	Unanswered []string `json:"Unanswered"`
}

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

// Props renders n for a representation's AdditionalProps.
func (n Notes) Props() map[string]any {
	return map[string]any{
		"person":     n.Person,
		"refused":    toAny(n.Refused),
		"unanswered": toAny(n.Unanswered),
	}
}

func (n Notes) refused(v string) bool    { return contains(n.Refused, v) }
func (n Notes) unanswered(v string) bool { return contains(n.Unanswered, v) }

func toAny(list []string) []any {
	out := make([]any, 0, len(list))
	for _, s := range list {
		out = append(out, s)
	}
	return out
}

// FromProps reads the notes from a representation's AdditionalProps. Absent
// or malformed notes read as no person, so no reason is given.
func FromProps(props []*structpb.Struct) Notes {
	for _, st := range props {
		v, ok := st.GetFields()[PropKey]
		if !ok {
			continue
		}
		m := v.GetStructValue().GetFields()
		n := Notes{Person: m["person"].GetBoolValue()}
		for _, x := range m["refused"].GetListValue().GetValues() {
			n.Refused = append(n.Refused, x.GetStringValue())
		}
		for _, x := range m["unanswered"].GetListValue().GetValues() {
			n.Unanswered = append(n.Unanswered, x.GetStringValue())
		}
		return n
	}
	return Notes{}
}
