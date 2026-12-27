package access

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strconv"
	"strings"

	"github.com/opentdf/platform/lib/flattening"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	otdfSDK "github.com/opentdf/platform/sdk"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"google.golang.org/protobuf/types/known/wrapperspb"

	ent "github.com/opentdf/platform/service/entity"
	"github.com/opentdf/platform/service/internal/access/v2/obligations"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/opentdf/platform/service/internal/chainsubject"
	"github.com/opentdf/platform/service/internal/readcount"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
)

var (
	ErrMissingRequiredSDK                       = errors.New("access: missing required SDK")
	ErrInvalidEntityType                        = errors.New("access: invalid entity type")
	ErrFailedToWithRequestTokenEntityIdentifier = errors.New("access: failed to use request token as entity identifier - none found in context")
	ErrInvalidWithRequestTokenEntityIdentifier  = errors.New("access: invalid use request token as entity identifier - must be true if provided")
	ErrResourceDecisionLengthMismatch           = errors.New("access: resource decision length mismatch")
	ErrResourceDecisionIDMismatch               = errors.New("access: resource decision ID mismatch")

	requestAuthTokenEphemeralID = "with-request-token-auth-entity"
)

type JustInTimePDP struct {
	logger *logger.Logger
	sdk    *otdfSDK.SDK
	// embedded entitlement PDP
	pdp *PolicyDecisionPoint
	// embedded obligations PDP
	obligationsPDP *obligations.ObligationsPolicyDecisionPoint
	// optional local subject mapping matcher; when set, getMatchedSubjectMappings
	// avoids an SDK round-trip and serves from the in-memory store.
	matcher SubjectMappingMatcher
	// optional device rules of the policy; when set, they narrow what each
	// subject keeps given the devices of its chain, none included: a
	// requirement drops what it guards when no device meets it. Read-only:
	// the store owns them.
	deviceRules *chaindevice.Rules
}

// NewJustInTimePDP creates a new Policy Decision Point instance with no in-memory policy and a remote connection
// via authenticated SDK, then fetches all entitlement policy from provided store interface or policy services directly.
func NewJustInTimePDP(
	ctx context.Context,
	log *logger.Logger,
	sdk *otdfSDK.SDK,
	store EntitlementPolicyStore,
	allowDirectEntitlements bool,
	namespacedPolicy bool,
) (*JustInTimePDP, error) {
	var err error

	if sdk == nil {
		return nil, ErrMissingRequiredSDK
	}
	if log == nil {
		log, err = logger.NewLogger(defaultFallbackLoggerConfig)
		if err != nil {
			return nil, fmt.Errorf("failed to initialize new PDP logger and none was provided: %w", err)
		}
	}

	p := &JustInTimePDP{
		sdk:    sdk,
		logger: log,
	}

	// If no store is provided, have EntitlementPolicyRetriever fetch from policy services
	if store == nil || !store.IsEnabled() || !store.IsReady(ctx) {
		log.DebugContext(ctx, "no EntitlementPolicyStore provided or not yet ready, will retrieve directly from policy services")
		store = NewEntitlementPolicyRetriever(sdk)
	}
	if m, ok := store.(SubjectMappingMatcher); ok {
		p.matcher = m
	}
	if d, ok := store.(DeviceRuleSource); ok {
		p.deviceRules = d.DeviceRules()
	}

	allAttributes, err := store.ListAllAttributes(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list cached attributes: %w", err)
	}
	allSubjectMappings, err := store.ListAllSubjectMappings(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list cached subject mappings: %w", err)
	}
	allRegisteredResources, err := store.ListAllRegisteredResources(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch all registered resources: %w", err)
	}
	allObligations, err := store.ListAllObligations(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch all obligations: %w", err)
	}

	pdp, err := NewPolicyDecisionPoint(ctx, log, allAttributes, allSubjectMappings, allRegisteredResources, allowDirectEntitlements, namespacedPolicy)
	if err != nil {
		return nil, fmt.Errorf("failed to create new policy decision point: %w", err)
	}
	p.pdp = pdp

	obligationsPDP, err := obligations.NewObligationsPolicyDecisionPoint(
		ctx,
		log,
		pdp.allEntitleableAttributesByValueFQN,
		pdp.allRegisteredResourceValuesByFQN,
		allObligations,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to create new obligations policy decision point: %w", err)
	}
	p.obligationsPDP = obligationsPDP

	return p, nil
}

// GetDecision retrieves the decision for the provided entity identifier, action, and resources.
//
// Obligations are not entity-driven, so the actions, attributes, and decision request context are checked against
// Policy to determine which are triggered. The triggered obligations are compared against those the caller (PEP)
// reports that it can fulfill to ensure all can be satisfied.
//
// Then, it resolves the Entity Identifier into either the Registered Resource or a Token/Entity Chain and roundtrips to ERS
// for their representations. In the case of multiple entity representations, entitlement means ALL representations are entitled.
//
// The result is a single consolidated Decision object with one resource decision per requested resource: where access means
// full entitlement + all triggered obligations fulfillable.
//
// Individual entity representation decisions are audited separately to maintain visibility into the decision process.
//
// | Entity entitled | Triggered obligations are fulfillable | Decision |  Required Obligations Returned |
// | --------------- | ------------------------------------- | -------- | ------------------------------ |
// | Yes             | Yes								     | Permit   | Yes                            |
// | Yes             | No							         | Deny     | Yes (allows corrective action) |
// | No              | Yes							         | Deny     | No                             |
// | No              | No							         | Deny     | No                             |
func (p *JustInTimePDP) GetDecision(
	ctx context.Context,
	entityIdentifier *authzV2.EntityIdentifier,
	action *policy.Action,
	resources []*authzV2.Resource,
	requestContext *policy.RequestContext,
	fulfillableObligationValueFQNs []string,
) (*Decision, error) {
	var (
		resolved resolvedChain
		err      error
	)

	// Because there are three possible types of entities, check obligations first to more easily handle decisioning logic
	obligationDecision, err := p.obligationsPDP.GetAllTriggeredObligationsAreFulfilled(
		ctx,
		resources,
		action,
		requestContext,
		fulfillableObligationValueFQNs,
	)
	if err != nil {
		return nil, fmt.Errorf("failed to check obligations: %w", err)
	}
	hasRequiredObligations := len(obligationDecision.RequiredObligationValueFQNs) > 0
	allObligationsSatisfied := (!hasRequiredObligations || obligationDecision.AllObligationsSatisfied)

	switch entityIdentifier.GetIdentifier().(type) {
	case *authzV2.EntityIdentifier_EntityChain:
		resolved, err = p.resolveEntitiesFromEntityChain(ctx, entityIdentifier.GetEntityChain(), resources, action.GetName())

	case *authzV2.EntityIdentifier_Token:
		resolved, err = p.resolveEntitiesFromToken(ctx, entityIdentifier.GetToken(), resources, action.GetName())

	case *authzV2.EntityIdentifier_WithRequestToken:
		resolved, err = p.resolveEntitiesFromRequestToken(ctx, entityIdentifier.GetWithRequestToken(), resources, action.GetName())

	case *authzV2.EntityIdentifier_RegisteredResourceValueFqn:
		regResValueFQN := strings.ToLower(entityIdentifier.GetRegisteredResourceValueFqn())
		// Registered resources do not have entity representations, so only one decision is made
		decision, entitlements, err := p.pdp.GetDecisionRegisteredResource(ctx, regResValueFQN, action, resources)
		if err != nil {
			return nil, fmt.Errorf("failed to get decision for registered resource value FQN [%s]: %w", regResValueFQN, err)
		}
		if decision == nil {
			return nil, fmt.Errorf("decision is nil for registered resource value FQN [%s]", regResValueFQN)
		}

		// Apply obligations (no consolidation needed for single entity)
		resourceDecisions, auditResourceDecisions, err := applyObligationsAndConsolidate(nil, decision, obligationDecision)
		if err != nil {
			return nil, fmt.Errorf("failed to apply obligations for registered resource [%s]: %w", regResValueFQN, err)
		}

		entitledWithAnyObligationsSatisfied := decision.AllPermitted && allObligationsSatisfied
		decision.AllPermitted = entitledWithAnyObligationsSatisfied
		decision.Results = resourceDecisions

		p.auditDecision(
			ctx,
			auditedActor{id: regResValueFQN, entityID: regResValueFQN},
			action,
			entitledWithAnyObligationsSatisfied,
			entitlements,
			fulfillableObligationValueFQNs,
			obligationDecision,
			resources,
			auditResourceDecisions,
		)
		return decision, nil

	default:
		return nil, ErrInvalidEntityType
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve entity identifier: %w", err)
	}

	// Get a decision on each entity representation and consolidate into an overall decision
	var resourceDecisionsAcrossAllEntityReps []ResourceDecision
	allPermitted := true

	for _, entityRep := range resolved.subjects {
		entityRepresentationDecision, entitlements, err := p.pdp.getDecision(ctx, entityRep, action, resources, p.deviceRules, resolved.devices)
		if err != nil {
			return nil, fmt.Errorf("failed to get decision for entityRepresentation with original id [%s]: %w", entityRep.GetOriginalId(), err)
		}
		if entityRepresentationDecision == nil {
			return nil, fmt.Errorf("decision is nil: %w", err)
		}

		// If any entity lacks access to any resource, update overall decision denial
		if !entityRepresentationDecision.AllPermitted {
			allPermitted = false
		}

		// Add obligations (if entitled) to the entity rep decision, prep audit records for each resource decision,
		// and consolidate resource decisions across all entity reps
		var auditResourceDecisions []ResourceDecision
		resourceDecisionsAcrossAllEntityReps, auditResourceDecisions, err = applyObligationsAndConsolidate(
			resourceDecisionsAcrossAllEntityReps,
			entityRepresentationDecision,
			obligationDecision,
		)
		if err != nil {
			return nil, fmt.Errorf("failed to apply obligations and consolidate for entity representation [%s]: %w", entityRep.GetOriginalId(), err)
		}

		// Audit decision for this entity representation
		entityAllPermitted := entityRepresentationDecision.AllPermitted && allObligationsSatisfied
		p.auditDecision(
			ctx,
			actorOf(entityRep),
			action,
			entityAllPermitted,
			entitlements,
			fulfillableObligationValueFQNs,
			obligationDecision,
			resources,
			auditResourceDecisions,
		)
	}

	allEntitledWithAllObligationsSatisfied := allPermitted && allObligationsSatisfied
	return &Decision{
		AllPermitted: allEntitledWithAllObligationsSatisfied,
		Results:      resourceDecisionsAcrossAllEntityReps,
	}, nil
}

// GetEntitlements retrieves the entitlements for the provided entity identifier.
// It resolves the entity identifier to get the entity representations and then calls the embedded PDP to get the entitlements.
func (p *JustInTimePDP) GetEntitlements(
	ctx context.Context,
	entityIdentifier *authzV2.EntityIdentifier,
	withComprehensiveHierarchy bool,
) ([]*authzV2.EntityEntitlements, error) {
	p.logger.DebugContext(ctx, "getting entitlements - resolving entity chain")

	var (
		resolved resolvedChain
		err      error
	)

	switch entityIdentifier.GetIdentifier().(type) {
	case *authzV2.EntityIdentifier_EntityChain:
		resolved, err = p.resolveEntitiesFromEntityChain(ctx, entityIdentifier.GetEntityChain(), nil, "")

	case *authzV2.EntityIdentifier_Token:
		resolved, err = p.resolveEntitiesFromToken(ctx, entityIdentifier.GetToken(), []*authzV2.Resource{}, "")

	case *authzV2.EntityIdentifier_RegisteredResourceValueFqn:
		p.logger.DebugContext(ctx, "getting entitlements - resolving registered resource value FQN")
		regResValueFQN := strings.ToLower(entityIdentifier.GetRegisteredResourceValueFqn())
		// registered resources do not have entity representations, so we can skip the remaining logic
		return p.pdp.GetEntitlementsRegisteredResource(ctx, regResValueFQN, withComprehensiveHierarchy)

	case *authzV2.EntityIdentifier_WithRequestToken:
		resolved, err = p.resolveEntitiesFromRequestToken(ctx, entityIdentifier.GetWithRequestToken(), []*authzV2.Resource{}, "")

	default:
		return nil, fmt.Errorf("entity type %T: %w", entityIdentifier.GetIdentifier(), ErrInvalidEntityType)
	}
	if err != nil {
		return nil, fmt.Errorf("failed to resolve entities from entity identifier: %w", err)
	}

	matchedSubjectMappings, err := p.getMatchedSubjectMappings(ctx, resolved.subjects)
	if err != nil {
		return nil, fmt.Errorf("failed to get matched subject mappings: %w", err)
	}
	// If no subject mappings matched, return empty entitlements
	if len(matchedSubjectMappings) == 0 {
		p.logger.DebugContext(ctx, "matched subject mappings is empty")
		return nil, nil
	}

	entitlements, err := p.pdp.GetEntitlements(ctx, resolved.subjects, matchedSubjectMappings, withComprehensiveHierarchy)
	if err != nil {
		return nil, fmt.Errorf("failed to get entitlements: %w", err)
	}
	narrowEntityEntitlements(ctx, p.logger, entitlements, p.deviceRules, resolved.devices)
	return entitlements, nil
}

// getMatchedSubjectMappings retrieves the subject mappings for the provided entity representations
func (p *JustInTimePDP) getMatchedSubjectMappings(
	ctx context.Context,
	entityRepresentations []*entityresolutionV2.EntityRepresentation,
) ([]*policy.SubjectMapping, error) {
	// Break the entities down into their properties/selectors and retrieve only those subject mappings
	subjectProperties := make([]*policy.SubjectProperty, 0)
	subjectPropertySet := make(map[string]struct{})
	for _, entityRep := range entityRepresentations {
		for _, entity := range entityRep.GetAdditionalProps() {
			flattened, err := flattening.Flatten(entity.AsMap())
			if err != nil {
				return nil, fmt.Errorf("failed to flatten entity representation: %w", err)
			}
			for _, item := range flattened.Items {
				if _, ok := subjectPropertySet[item.Key]; !ok {
					subjectProperties = append(subjectProperties, &policy.SubjectProperty{
						ExternalSelectorValue: item.Key,
					})
				}
			}
		}
	}

	// Prefer a local matcher (e.g. file-backed store) to avoid an SDK round-trip.
	if p.matcher != nil {
		return p.matcher.MatchSubjectMappings(ctx, subjectProperties)
	}

	// Greedily retrieve the filtered subject mappings that match one of the subject properties
	req := &subjectmapping.MatchSubjectMappingsRequest{
		SubjectProperties: subjectProperties,
	}
	rsp, err := p.sdk.SubjectMapping.MatchSubjectMappings(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("failed to match subject mappings: %w", err)
	}
	return rsp.GetSubjectMappings(), nil
}

// resolvedChain is an entity identifier resolved for decisioning: the
// representations every one of which must be entitled, and the devices that
// ride with them and narrow what each of them keeps (see chaindevice).
type resolvedChain struct {
	subjects []*entityresolutionV2.EntityRepresentation
	devices  []chaindevice.Device
}

// resolveEntitiesFromEntityChain roundtrips to ERS to resolve the entity
// chain, its claims environment entities included, so the ERS can tell a
// device from the request's environment by what it resolves to. Both decisioning and
// entitlements then partition the representations alike:
//   - a representation of a non-environment entity is a subject, as it always
//     was, and if it carries a device marker the device is also one of the
//     chain's devices;
//   - a representation of an environment entity that carries a device marker
//     (a device that comes with a person) is a device, not a subject, since a
//     device never holds the person's entitlements;
//   - every other environment entity is skipped, as upstream OpenTDF does.
//
// A representation that names no entity of the chain is a subject, so an
// unexpected one must be entitled rather than ignored. The ERS binds a device
// to the subjects it is sent, so the partition must be the one it saw: a
// chain in which a subject and an environment entity share an ID is refused
// before the ERS is asked, and so is a response with two representations of
// one ID.
func (p *JustInTimePDP) resolveEntitiesFromEntityChain(
	ctx context.Context,
	entityChain *entity.EntityChain,
	resources []*authzV2.Resource,
	action string,
) (resolvedChain, error) {
	p.logger.DebugContext(
		ctx,
		"resolving entities from entity chain",
		slog.String("entity_chain_id", entityChain.GetEphemeralId()),
	)

	// Only a claims entity can resolve to a device, so every other
	// environment entity (a token's client ID, say) is skipped before the ERS,
	// as upstream does: resolving it would cost an ERS lookup that can fail
	// the decision.
	var entities []*entity.Entity
	for _, chained := range entityChain.GetEntities() {
		if chained.GetCategory() == entity.Entity_CATEGORY_ENVIRONMENT && chained.GetClaims() == nil {
			continue
		}
		entities = append(entities, chained)
	}
	// The ERS names a representation after its entity's ephemeral ID, or
	// EntityIDPrefix and its index in the request when the entity has none.
	environmentIDs := make(map[string]bool)
	subjectIDs := make(map[string]bool)
	for i, chained := range entities {
		id := chained.GetEphemeralId()
		if id == "" {
			id = ent.EntityIDPrefix + strconv.Itoa(i)
		}
		if chained.GetCategory() == entity.Entity_CATEGORY_ENVIRONMENT {
			environmentIDs[id] = true
		} else {
			subjectIDs[id] = true
		}
		if environmentIDs[id] && subjectIDs[id] {
			return resolvedChain{}, fmt.Errorf("entity ID %q is used by both a subject and an environment entity", id)
		}
	}
	if len(subjectIDs) == 0 {
		return resolvedChain{}, errors.New("no subject entities to resolve - all were environment entities and skipped")
	}

	ersResp, err := p.sdk.EntityResolutionV2.ResolveEntities(ctx, &entityresolutionV2.ResolveEntitiesRequest{Entities: entities, Resources: resources, Action: action})
	if err != nil {
		return resolvedChain{}, fmt.Errorf("failed to resolve entities: %w", err)
	}
	entityRepresentations := ersResp.GetEntityRepresentations()
	if entityRepresentations == nil {
		return resolvedChain{}, fmt.Errorf("failed to get entity representations: %w", err)
	}

	var resolved resolvedChain
	repIDs := make(map[string]bool, len(entityRepresentations))
	for _, rep := range entityRepresentations {
		id := rep.GetOriginalId()
		if repIDs[id] {
			return resolvedChain{}, fmt.Errorf("entity resolution returned two entity representations with ID %q", id)
		}
		repIDs[id] = true
		isSubject := !environmentIDs[id]
		if isSubject {
			resolved.subjects = append(resolved.subjects, rep)
		}
		d, ok := chaindevice.FromRepresentation(rep)
		if !ok {
			continue
		}
		p.logger.DebugContext(
			ctx, "entity in the chain is a device that narrows its subjects",
			slog.String("entity_id", id),
			slog.Bool("is_subject", isSubject),
			slog.String("class", d.Class),
			slog.Bool("bound", d.Bound),
		)
		resolved.devices = append(resolved.devices, d)
	}
	if len(resolved.subjects) == 0 {
		return resolvedChain{}, errors.New("no subject entity representations returned by entity resolution")
	}
	return resolved, nil
}

// resolveEntitiesFromToken roundtrips to ERS to create the token's entity
// chain and resolves it as resolveEntitiesFromEntityChain does.
func (p *JustInTimePDP) resolveEntitiesFromToken(
	ctx context.Context,
	token *entity.Token,
	resources []*authzV2.Resource,
	action string,
) (resolvedChain, error) {
	// WARNING: do not log the token JWT, just its ID
	p.logger.DebugContext(ctx, "resolving entities from token", slog.String("token_ephemeral_id", token.GetEphemeralId()))
	ersResp, err := p.sdk.EntityResolutionV2.CreateEntityChainsFromTokens(ctx, &entityresolutionV2.CreateEntityChainsFromTokensRequest{Tokens: []*entity.Token{token}, Resources: resources, Action: action})
	if err != nil {
		return resolvedChain{}, fmt.Errorf("failed to create entity chains from token: %w", err)
	}
	entityChains := ersResp.GetEntityChains()
	if len(entityChains) != 1 {
		return resolvedChain{}, fmt.Errorf("received %d entity chains in ERS response but expected exactly 1", len(entityChains))
	}
	return p.resolveEntitiesFromEntityChain(ctx, entityChains[0], resources, action)
}

// resolveEntitiesFromRequestToken pulls the request token off the context where it has been set upstream
// by an interceptor and builds an entity.Token that it then resolves
func (p *JustInTimePDP) resolveEntitiesFromRequestToken(
	ctx context.Context,
	withRequestToken *wrapperspb.BoolValue,
	resources []*authzV2.Resource,
	action string,
) (resolvedChain, error) {
	if !withRequestToken.GetValue() {
		return resolvedChain{}, ErrInvalidWithRequestTokenEntityIdentifier
	}
	rawToken := ctxAuth.GetRawAccessTokenFromContext(ctx, p.logger)
	if rawToken == "" {
		return resolvedChain{}, ErrFailedToWithRequestTokenEntityIdentifier
	}
	token := &entity.Token{
		Jwt:         rawToken,
		EphemeralId: requestAuthTokenEphemeralID,
	}

	return p.resolveEntitiesFromToken(ctx, token, resources, action)
}

// narrowEntityEntitlements removes from each entity's entitlements the value
// FQNs the rules do not let it keep given the devices of its chain, none
// included: a requirement drops what it guards when no device meets it. What
// is dropped is logged at Info, per entity.
func narrowEntityEntitlements(
	ctx context.Context,
	l *logger.Logger,
	entitlements []*authzV2.EntityEntitlements,
	rules *chaindevice.Rules,
	devices []chaindevice.Device,
) {
	if !rules.Narrows(devices) {
		return
	}
	for _, e := range entitlements {
		dropped := narrowGrants(e.GetActionsPerAttributeValueFqn(), rules, devices)
		logDroppedGrants(ctx, l.With("entity_id", e.GetEphemeralId()).Logger, dropped, len(devices))
	}
}

// unverifiedActorPrefix starts the audited actor of a subject no verified
// token names. No verified actor ID starts with it.
const unverifiedActorPrefix = "unverified:"

// CallerClientID is the authenticated client that asked for the decision, as
// the platform's own authentication recorded it, never a request header's word.
func CallerClientID(ctx context.Context) string {
	id, err := ctxAuth.GetClientIDFromContext(ctx, true)
	switch {
	case errors.Is(err, ctxAuth.ErrConflictClientID):
		return "conflict"
	case err != nil:
		return "none"
	}
	return id
}

// auditedActor is who a decision's audit event names.
type auditedActor struct {
	id string
	// entityID is the ID the request, or the resolver, gave the entity.
	entityID string
	subject  chainsubject.Subject
	verified bool
}

// actorOf is the person rep's token named, when the resolver verified one (see
// chainsubject). Otherwise it is rep's ID, which in a chain is the caller's
// word, behind unverifiedActorPrefix, so it never reads as a verified actor.
func actorOf(rep *entityresolutionV2.EntityRepresentation) auditedActor {
	id := rep.GetOriginalId()
	if subject, ok := chainsubject.FromRepresentation(rep); ok {
		return auditedActor{id: subject.ActorID, entityID: id, subject: subject, verified: true}
	}
	return auditedActor{id: unverifiedActorPrefix + id, entityID: id}
}

// auditDecision logs a GetDecisionV2 audit event with obligation information.
// The auditResourceDecisions parameter should contain the full obligation context including
// for non-entitled resources, which is intentionally excluded from the actual response.
func (p *JustInTimePDP) auditDecision(
	ctx context.Context,
	actor auditedActor,
	action *policy.Action,
	allPermitted bool,
	entitlements map[string][]*policy.Action,
	fulfillableObligationValueFQNs []string,
	obligationDecision obligations.ObligationPolicyDecision,
	resources []*authzV2.Resource,
	auditResourceDecisions []ResourceDecision,
) {
	// Determine audit decision result
	auditDecision := audit.GetDecisionResultDeny
	if allPermitted {
		auditDecision = audit.GetDecisionResultPermit
	}

	caller := CallerClientID(ctx)
	reads := p.logger.Audit.CatalogReads()
	if audit.ReadModeOf(ctx) == audit.ReadCounted && reads.AskedBy(caller, action.GetName()) {
		countReads(reads, actor, resources, auditResourceDecisions)
	}
	if audit.ReadModeOf(ctx) == audit.ReadCounted {
		// The line, written only with refusals logged, says what was refused;
		// what was permitted is in a count, here or in the key service.
		auditResourceDecisions = slices.DeleteFunc(slices.Clone(auditResourceDecisions), func(d ResourceDecision) bool { return d.Passed })
	}
	if allPermitted && reads.OmitsEntitlements(caller) {
		entitlements = nil
	}

	p.logger.Audit.GetDecisionV2(ctx, audit.GetDecisionV2EventParams{
		EntityID:                       actor.id,
		RequestEntityID:                actor.entityID,
		SubjectVerified:                actor.verified,
		AccountID:                      actor.subject.AccountID,
		Issuer:                         actor.subject.Issuer,
		Caller:                         caller,
		ActionName:                     action.GetName(),
		Decision:                       auditDecision,
		Entitlements:                   entitlements,
		FulfillableObligationValueFQNs: fulfillableObligationValueFQNs,
		ObligationsSatisfied:           obligationDecision.AllObligationsSatisfied,
		ResourceDecisions:              auditResourceDecisions,
	})
}

// countReads counts a catalog server's question, one read for each resource.
// resources and decisions are in the same order.
func countReads(reads *audit.CatalogReads, actor auditedActor, resources []*authzV2.Resource, decisions []ResourceDecision) {
	account := ""
	if actor.verified {
		// One account may have several subjects.
		account = strings.ToLower(cmp.Or(actor.subject.AccountID, actor.subject.Sub))
	}
	for i, decision := range decisions {
		read := readcount.Read{Kind: readcount.KindCatalog, Result: readcount.ResultAllowed, Account: account}
		if !decision.Passed {
			read.Result, read.Reason = readcount.ResultRefused, decision.DenyReason
		}
		if i < len(resources) {
			read.Creator = readcount.Creator(resources[i].GetAttributeValues().GetFqns())
		}
		reads.Record(read)
	}
}
