// Package chainsubject is the contract between an entity resolver and the PDP
// for who a subject of a decision is, by a token the resolver verified.
//
// A caller names the entities of a chain as it likes, so an entity's ID says
// nothing about the person. The resolver (the composite) writes the verified
// person into the representation, under PropKey in an AdditionalProps struct,
// and the PDP names that person in the decision's audit event. Only the
// composite writes it: a resolver that copies the caller's claims into a
// representation (the claims and multi-strategy resolvers) drops PropKey from
// them, so a caller cannot name someone else.
package chainsubject

import (
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
)

// PropKey is the AdditionalProps key the subject travels under. It is
// reserved: no properties_key may use it.
const PropKey = "arkavo_verified_subject"

// Subject is a person or agent named by a token the resolver verified.
type Subject struct {
	// ActorID names the subject in an audit event, the same on every route.
	ActorID string
	Sub     string
	// AccountID is empty when the token carries none.
	AccountID string
	// Issuer is the token's. A sub is unique only within it.
	Issuer string
}

// Props renders s for a representation's AdditionalProps.
func (s Subject) Props() map[string]any {
	return map[string]any{"actor_id": s.ActorID, "sub": s.Sub, "account_id": s.AccountID, "issuer": s.Issuer}
}

// FromRepresentation returns the verified subject rep carries, if any. One
// without an actor ID or a sub is none.
func FromRepresentation(rep *entityresolutionV2.EntityRepresentation) (Subject, bool) {
	for _, props := range rep.GetAdditionalProps() {
		field, ok := props.GetFields()[PropKey]
		if !ok {
			continue
		}
		f := field.GetStructValue().GetFields()
		s := Subject{
			ActorID:   f["actor_id"].GetStringValue(),
			Sub:       f["sub"].GetStringValue(),
			AccountID: f["account_id"].GetStringValue(),
			Issuer:    f["issuer"].GetStringValue(),
		}
		return s, s.ActorID != "" && s.Sub != ""
	}
	return Subject{}, false
}
