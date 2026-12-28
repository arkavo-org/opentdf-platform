package audit

import (
	"context"
	"fmt"
	"time"
)

type DecisionResult int

const (
	GetDecisionResultPermit DecisionResult = iota
	GetDecisionResultDeny
)

func (dr DecisionResult) String() string {
	return [...]string{
		"permit",
		"deny",
	}[dr]
}

// EntityChainEntitlement is an entity that took part. What it holds is not logged.
type EntityChainEntitlement struct {
	EntityID       string `json:"entityId"`
	EntityCatagory string `json:"entityCatagory"`
}

type EntityDecision struct {
	EntityID string `json:"id"`
	Decision string `json:"decision"`
}

type GetDecisionEventParams struct {
	Decision                DecisionResult
	EntityChainEntitlements []EntityChainEntitlement
	EntityChainID           string
	EntityDecisions         []EntityDecision
	ResourceAttributeID     string
	FQNs                    []string
}

// GetDecisionV2EventParams is what a decision line says: who asked for what and
// the result with its rules, not what else the person holds.
type GetDecisionV2EventParams struct {
	// EntityID is the audited actor.
	EntityID string
	// RequestEntityID is the ID the decision request gave the entity.
	RequestEntityID string
	// SubjectVerified is whether EntityID comes from a token the entity
	// resolver verified, AccountID the account that token named and Issuer
	// who issued it.
	SubjectVerified bool
	AccountID       string
	Issuer          string
	// Caller is the authenticated client that asked.
	Caller                         string
	ActionName                     string
	Decision                       DecisionResult
	FulfillableObligationValueFQNs []string
	ObligationsSatisfied           bool
	// Allow ResourceDecisions to be typed by the caller as structure is in-flight
	ResourceDecisions any
}

func CreateGetDecisionEvent(ctx context.Context, params GetDecisionEventParams) (*EventObject, error) {
	auditDataFromContext := GetAuditDataFromContext(ctx)

	// Get result from decision
	result := ActionResultSuccess
	if params.Decision == GetDecisionResultDeny {
		result = ActionResultFailure
	}

	return &EventObject{
		Object: auditEventObject{
			Type: ObjectTypeEntityObject,
			ID:   fmt.Sprintf("%s-%s", params.EntityChainID, params.ResourceAttributeID),
			Attributes: eventObjectAttributes{
				Attrs: params.FQNs,
			},
		},
		Action: eventAction{
			Type:   ActionTypeRead,
			Result: result,
		},
		Actor: auditEventActor{
			ID:         params.EntityChainID,
			Attributes: buildActorAttributes(params.EntityChainEntitlements),
		},
		EventMetaData: buildEventMetadata(params.EntityDecisions),
		ClientInfo: eventClientInfo{
			Platform:  "authorization",
			UserAgent: auditDataFromContext.UserAgent,
			RequestIP: auditDataFromContext.RequestIP,
		},
		RequestID: auditDataFromContext.RequestID,
		Timestamp: time.Now().Format(time.RFC3339),
	}, nil
}

func CreateV2GetDecisionEvent(ctx context.Context, params GetDecisionV2EventParams) (*EventObject, error) {
	auditDataFromContext := GetAuditDataFromContext(ctx)

	// Get result from decision
	result := ActionResultSuccess
	if params.Decision == GetDecisionResultDeny {
		result = ActionResultFailure
	}

	fulfillable := params.FulfillableObligationValueFQNs
	if fulfillable == nil {
		fulfillable = []string{}
	}

	// Build event metadata with both resource decisions and obligations
	eventMetadata := auditEventMetadata{
		"resource_decisions":                params.ResourceDecisions,
		"fulfillable_obligation_value_fqns": fulfillable,
		"obligations_satisfied":             params.ObligationsSatisfied,
		"entity_id":                         params.RequestEntityID,
		"subject_verified":                  params.SubjectVerified,
		"account_id":                        params.AccountID,
		"issuer":                            params.Issuer,
		"caller":                            params.Caller,
	}

	return &EventObject{
		Object: auditEventObject{
			ID:   params.EntityID + "-" + params.ActionName,
			Type: ObjectTypeEntityObject,
			Name: "decisionRequest-" + params.ActionName,
		},
		Action: eventAction{
			Type:   ActionTypeRead,
			Result: result,
		},
		Actor: auditEventActor{
			ID:         params.EntityID,
			Attributes: []any{},
		},
		EventMetaData: eventMetadata,
		ClientInfo: eventClientInfo{
			Platform:  "authorization.v2",
			UserAgent: auditDataFromContext.UserAgent,
			RequestIP: auditDataFromContext.RequestIP,
		},
		RequestID: auditDataFromContext.RequestID,
		Timestamp: time.Now().Format(time.RFC3339),
	}, nil
}

func buildActorAttributes(entityChainEntitlements []EntityChainEntitlement) []any {
	actorAttributes := make([]any, len(entityChainEntitlements))
	for i, v := range entityChainEntitlements {
		actorAttributes[i] = struct {
			EntityID       string `json:"entityId"`
			EntityCategory string `json:"entityCategory"`
		}{
			EntityID:       v.EntityID,
			EntityCategory: v.EntityCatagory,
		}
	}
	return actorAttributes
}

func buildEventMetadata(entityDecisions []EntityDecision) auditEventMetadata {
	entities := make([]map[string]any, len(entityDecisions))

	for i, v := range entityDecisions {
		entities[i] = map[string]any{
			"id":       v.EntityID,
			"decision": v.Decision,
		}
	}

	return auditEventMetadata{
		"entities": entities,
	}
}
