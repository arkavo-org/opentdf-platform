package composite

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	patreon "github.com/opentdf/platform/service/entityresolution/patreon/v2"
	"github.com/opentdf/platform/service/entityresolution/source"
	"github.com/opentdf/platform/service/internal/agentstatus"
	"github.com/opentdf/platform/service/internal/auth"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/internal/purchasestatus"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/config"
)

// sourceFactories builds a source from its config, by source type. Validate
// has already checked the options, so a factory only reads them.
var sourceFactories = map[string]func(SourceConfig) (source.Source, error){
	typePatreonToken: func(sc SourceConfig) (source.Source, error) {
		cfg, err := patreonOptions(sc.Options)
		if err != nil {
			return nil, err
		}
		return patreon.NewTokenSource(cfg), nil
	},
	typeTokenClaims: buildClaimsSource,
	typeOwnAccount: func(sc SourceConfig) (source.Source, error) {
		if len(sc.Grants) != 1 {
			return nil, errors.New("an own-account source needs exactly one definition")
		}
		return newPurchaseSource(sc.Grants[0], nil), nil
	},
	typeFixed: func(sc SourceConfig) (source.Source, error) {
		opts, err := decodeFixedOptions(sc.Options)
		if err != nil {
			return nil, err
		}
		return newFixedSource(sc.Grants[0], opts), nil
	},
}

// buildClaimsSource builds the source that grants the values of sc's
// definitions listed in the claim sc names.
func buildClaimsSource(sc SourceConfig) (source.Source, error) {
	claim, _ := sc.Options[optionClaim].(string)
	if claim == "" {
		return nil, fmt.Errorf("a %s source needs a non-empty string claim", sc.Type)
	}
	return newTokenClaimsSource(claim, sc.Grants), nil
}

// buildIdentitySource builds a source that reads identity (see
// SourceConfig.readsIdentity) over the source that reads the claims.
// Validate has already required identity_entities for it.
func buildIdentitySource(sc SourceConfig, identity *identityentities.Client, log *logger.Logger) (source.Source, error) {
	if identity == nil {
		return nil, fmt.Errorf("a %s source needs identity_entities", sc.Type)
	}
	if sc.Type == typePatreonIdentity {
		cfg, err := patreonOptions(sc.Options)
		if err != nil {
			return nil, err
		}
		return newIdentitySource(patreon.NewTokenSource(cfg), identity, sc.ID, sc.Type, false, log), nil
	}
	inner, err := buildClaimsSource(sc)
	if err != nil {
		return nil, err
	}
	// An identity-claims source also serves agents, whose delegated
	// entitlements ride their own token: identity is asked about persons
	// only, and every other subject keeps its token.
	return newIdentitySource(inner, identity, sc.ID, sc.Type, true, log), nil
}

// Register builds the composite resolver from the service config: it decodes
// and validates it, builds one CWT verifier per issuer, the configured
// sources, and the agent-status and publishing-status checkers when
// constraints.agent_status and constraints.publishing_status are set.
// Seal keys are decoded by New alone.
func Register(in config.ServiceConfig, log *logger.Logger) (*Service, error) {
	cfg, _, err := DecodeConfig(in)
	if err != nil {
		return nil, fmt.Errorf("decode composite entity resolution config: %w", err)
	}
	if err = cfg.Validate(); err != nil {
		return nil, fmt.Errorf("composite entity resolution config: %w", err)
	}
	log.Debug("composite entity resolution configuration", slog.Any("config", cfg))

	verifiers := make(map[string]claimsVerifier, len(cfg.Evidence.Issuers))
	for _, is := range cfg.Evidence.Issuers {
		v, vErr := auth.NewCWTVerifier(context.Background(), auth.CWTVerifierConfig{
			COSEKeysURL: is.COSEKeysURL,
			Issuer:      is.Issuer,
			Audience:    is.Audience,
			Algorithm:   "ES256",
		}, log)
		if vErr != nil {
			return nil, fmt.Errorf("evidence.issuers (%s): %w", is.Issuer, vErr)
		}
		verifiers[is.Issuer] = v
	}

	// Assigned only from a successful New: a typed nil *purchasestatus.Client
	// in the interface would read as set.
	var lookup purchaseLookup
	if cfg.PurchaseLookup.Enabled() {
		client, lErr := purchasestatus.New(cfg.PurchaseLookup)
		if lErr != nil {
			return nil, fmt.Errorf("purchase_lookup: %w", lErr)
		}
		lookup = client
	}
	// One identity client serves every source that reads identity, so they
	// share its cache and one lookup per account.
	var identity *identityentities.Client
	if cfg.IdentityEntities.Enabled() {
		identity, err = identityentities.New(cfg.IdentityEntities)
		if err != nil {
			return nil, fmt.Errorf("identity_entities: %w", err)
		}
	}
	sources := make([]configuredSource, 0, len(cfg.Sources))
	for _, sc := range cfg.Sources {
		if sc.Type == typePurchase {
			// Built here, not by a factory: it takes the lookup client.
			sources = append(sources, configuredSource{id: sc.ID, propsKey: sc.PropertiesKey, cap: newCapability(sc), src: newPurchaseSource(purchaseDefinition, lookup), deadline: sc.Deadline})
			continue
		}
		var src source.Source
		var sErr error
		if sc.readsIdentity() {
			src, sErr = buildIdentitySource(sc, identity, log)
		} else {
			build, ok := sourceFactories[sc.Type]
			if !ok {
				return nil, fmt.Errorf("source %q: unknown type %q", sc.ID, sc.Type)
			}
			src, sErr = build(sc)
		}
		if sErr != nil {
			return nil, fmt.Errorf("source %q: %w", sc.ID, sErr)
		}
		sources = append(sources, configuredSource{id: sc.ID, propsKey: sc.PropertiesKey, cap: newCapability(sc), src: src, deadline: sc.Deadline})
	}

	// A typed nil *agentstatus.Client in the interface would read as set, so
	// the checker is assigned only from a successful New.
	var checker agentstatus.Checker
	if cfg.Constraints.AgentStatus.Enabled() {
		client, aErr := agentstatus.New(cfg.Constraints.AgentStatus)
		if aErr != nil {
			return nil, fmt.Errorf("constraints.agent_status: %w", aErr)
		}
		checker = client
	}

	svc, err := New(cfg, verifiers, sources, checker, log)
	if err != nil {
		return nil, err
	}
	// Assigned only from a successful New, for the same typed-nil reason.
	if cfg.Constraints.PublishingStatus.Enabled() {
		client, pErr := publishingstatus.New(cfg.Constraints.PublishingStatus)
		if pErr != nil {
			return nil, fmt.Errorf("constraints.publishing_status: %w", pErr)
		}
		svc.publishing = client
	}
	return svc, nil
}
