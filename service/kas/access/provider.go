package access

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"sync"
	"time"

	"github.com/go-viper/mapstructure/v2"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/trust"
	"go.opentelemetry.io/otel/trace"
)

const (
	ErrHSM    = Error("hsm unexpected")
	ErrConfig = Error("invalid config")
)

type Provider struct {
	kaspb.AccessServiceServer
	SDK          *otdf.SDK
	AttributeSvc *url.URL
	KeyDelegator *trust.DelegatingKeyService
	// Deprecated: Use SecurityProvider instead
	CryptoProvider *security.StandardCrypto // Kept for backward compatibility
	Logger         *logger.Logger
	Config         *config.ServiceConfig
	KASConfig
	// securityConfig is a copy of securitySource as of the last ApplyConfig:
	// a configuration reload rewrites the source in place.
	securityConfig *config.SecurityConfig
	securitySource *config.SecurityConfig
	// configMu guards KASConfig, securityConfig and securitySource. It is
	// held only to copy or replace them, never while a request runs; see
	// forRequest.
	configMu sync.RWMutex
	trace.Tracer

	// RewrapChecks run on every rewrap request before any key is unwrapped,
	// in order; see RewrapCheck. Set them at registration, not per request.
	RewrapChecks []RewrapCheck

	// takedowns is the takedown list, or nil when takedowns are off. Set
	// once at registration by StartTakedowns; a config reload does not
	// change it.
	takedowns *TakedownList
}

type KASConfig struct {
	// AllowedAlgorithms are the key algorithms this KAS works with, by the
	// names a public key request uses. Unset (the default) sets no limit, as
	// upstream. See docs/Configuring.md for where it applies.
	AllowedAlgorithms []string `mapstructure:"allowed_algorithms" json:"allowed_algorithms"`

	// Which keys are currently the default.
	Keyring []CurrentKeyFor `mapstructure:"keyring" json:"keyring"`
	// Deprecated
	ECCertID string `mapstructure:"eccertid" json:"eccertid"`
	// Deprecated
	RSACertID string `mapstructure:"rsacertid" json:"rsacertid"`

	RootKey string `mapstructure:"root_key" json:"root_key"`

	KeyCacheExpiration time.Duration `mapstructure:"key_cache_expiration" json:"key_cache_expiration"`

	// Deprecated
	// Enables experimental EC rewrap support in TDFs
	// Enabling is required to parse KAOs with the `ec-wrapped` type,
	// and (currently) also enables responding with ECIES encrypted responses.
	ECTDFEnabled     bool    `mapstructure:"ec_tdf_enabled" json:"ec_tdf_enabled"`
	Preview          Preview `mapstructure:"preview" json:"preview"`
	RegisteredKASURI string  `mapstructure:"registered_kas_uri" json:"registered_kas_uri"`

	// EnforceDissem releases a policy with a non-empty dissem list only to a
	// requester whose token sub the list names exactly, for every caller.
	// Off (the default) keeps upstream's behaviour: dissem is logged as not
	// enforced and only the ABAC decision counts.
	EnforceDissem bool `mapstructure:"enforce_dissem" json:"enforce_dissem"`

	// RequireDataAttributes refuses the keys of a policy with no data
	// attributes. Off (the default) releases them without an access decision,
	// as upstream does.
	RequireDataAttributes bool `mapstructure:"require_data_attributes" json:"require_data_attributes"`

	// MaxMLKEMKAOsPerRequest caps the mlkem-wrapped key access objects in one
	// rewrap request, summed across its policies. Each one can cost a billed
	// KMS call before the policy binding and access decision are checked, so
	// the cap bounds what one request can spend. 0 means
	// DefaultMaxMLKEMKAOsPerRequest; a negative value is a config error.
	MaxMLKEMKAOsPerRequest int `mapstructure:"max_mlkem_kaos_per_request" json:"max_mlkem_kaos_per_request"`

	// Takedowns names the table of policy uuids whose keys rewrap refuses.
	// No table means no check. Read at startup only.
	Takedowns TakedownsConfig `mapstructure:"takedowns" json:"takedowns"`
}

// DecodeKASConfig reads services.kas. A string "true"/"false" (what an
// environment override supplies) decodes into a bool, and a decimal string
// into an int; any other string for those fields is an error, so a bad value
// stops the server at startup.
func DecodeKASConfig(in config.ServiceConfig) (KASConfig, error) {
	var cfg KASConfig
	dec, err := mapstructure.NewDecoder(&mapstructure.DecoderConfig{
		DecodeHook: mapstructure.ComposeDecodeHookFunc(
			mapstructure.StringToBoolHookFunc(),
			mapstructure.StringToIntHookFunc(),
			mapstructure.StringToTimeDurationHookFunc(),
		),
		Result: &cfg,
	})
	if err != nil {
		return cfg, err
	}
	if err := dec.Decode(in); err != nil {
		return cfg, err
	}
	if cfg.MaxMLKEMKAOsPerRequest < 0 {
		return cfg, fmt.Errorf("%w: max_mlkem_kaos_per_request must not be negative, got %d", ErrConfig, cfg.MaxMLKEMKAOsPerRequest)
	}
	if err := cfg.validateAlgorithms(); err != nil {
		return cfg, err
	}
	if err := cfg.Takedowns.Validate(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

type Preview struct {
	ECTDFEnabled  bool `mapstructure:"ec_tdf_enabled" json:"ec_tdf_enabled"`
	KeyManagement bool `mapstructure:"key_management" json:"key_management"`
	// MLKEMTDFEnabled enables rewrap of `mlkem-wrapped` KAOs (pure
	// ML-KEM-1024, FIPS 203), serving mlkem:1024 public keys, and ML-KEM-1024
	// client session keys in rewrap requests.
	// Same key as upstream opentdf/platform.
	MLKEMTDFEnabled bool `mapstructure:"mlkem_tdf_enabled" json:"mlkem_tdf_enabled"`
}

// Specifies the preferred/default key for a given algorithm type.
type CurrentKeyFor struct {
	Algorithm string `mapstructure:"alg" json:"alg"`
	KID       string `mapstructure:"kid" json:"kid"`
	// Indicates that the key should not be serves by default,
	// but instead is allowed for legacy reasons on decrypt (rewrap) only
	Legacy bool `mapstructure:"legacy" json:"legacy"`
}

func (p *Provider) IsReady(ctx context.Context) error {
	// TODO: Not sure what we want to check here?
	p.Logger.TraceContext(ctx, "checking readiness of kas service")
	return nil
}

// ApplyConfig stores the latest KAS configuration and tracks the associated security
// overrides. It logs when allowed_algorithms is set and when
// require_data_attributes is on, and warns when a change turned either off and
// when the configured clock skew exceeds the default.
func (p *Provider) ApplyConfig(cfg KASConfig, securityCfg *config.SecurityConfig) {
	var security *config.SecurityConfig
	if securityCfg != nil {
		c := *securityCfg
		security = &c
	}

	p.configMu.Lock()
	wasRequired, wasLimited := p.RequireDataAttributes, p.AllowedAlgorithms != nil
	p.KASConfig = cfg
	p.securityConfig = security
	p.securitySource = securityCfg
	p.configMu.Unlock()

	if p.Logger == nil {
		return
	}
	switch {
	case cfg.AllowedAlgorithms != nil:
		p.Logger.Info("key algorithms are limited", slog.Any("allowed_algorithms", cfg.AllowedAlgorithms))
	case wasLimited:
		p.Logger.Warn("key algorithms are no longer limited")
	}
	switch {
	case cfg.RequireDataAttributes:
		p.Logger.Info("policies without data attributes are refused")
	case wasRequired:
		p.Logger.Warn("policies without data attributes are no longer refused")
	}
	if skew := security.ClockSkew(); skew > config.DefaultUnsafeClockSkew {
		p.Logger.Warn("configured SRT acceptable skew exceeds default",
			slog.Duration("configured_skew", skew),
			slog.Duration("default_skew", config.DefaultUnsafeClockSkew),
		)
	}
}

// SecurityConfig exposes the security configuration last given to ApplyConfig:
// the caller's own, which a configuration reload changes, not the copy in use.
func (p *Provider) SecurityConfig() *config.SecurityConfig {
	p.configMu.RLock()
	defer p.configMu.RUnlock()
	return p.securitySource
}

// forRequest returns a copy of p for one request, so that the request sees one
// configuration throughout and a change never waits for it. Each RPC takes one
// before it reads any configuration.
func (p *Provider) forRequest() *Provider {
	p.configMu.RLock()
	defer p.configMu.RUnlock()
	return &Provider{
		AccessServiceServer: p.AccessServiceServer,
		SDK:                 p.SDK,
		AttributeSvc:        p.AttributeSvc,
		KeyDelegator:        p.KeyDelegator,
		CryptoProvider:      p.CryptoProvider,
		Logger:              p.Logger,
		Config:              p.Config,
		KASConfig:           p.KASConfig,
		securityConfig:      p.securityConfig,
		securitySource:      p.securitySource,
		Tracer:              p.Tracer,
		RewrapChecks:        p.RewrapChecks,
		takedowns:           p.takedowns,
	}
}

// acceptableSkew returns the tolerated clock skew for SRT validation, falling back to the
// global unsafe default when no override is present.
func (p *Provider) acceptableSkew() time.Duration {
	if p.securityConfig == nil {
		return config.DefaultUnsafeClockSkew
	}
	return p.securityConfig.ClockSkew()
}

func (kasCfg *KASConfig) UpgradeMapToKeyring(c *security.StandardCrypto) {
	switch {
	case kasCfg.ECCertID != "" && len(kasCfg.Keyring) > 0:
		panic("invalid kas cfg: please specify keyring or eccertid, not both")
	case len(kasCfg.Keyring) == 0:
		deprecatedOrDefault := func(kid, alg string) {
			if kid == "" {
				kid = c.FindKID(alg)
			}
			if kid == "" {
				// no known key for this algorithm type
				return
			}
			kasCfg.Keyring = append(kasCfg.Keyring, CurrentKeyFor{
				Algorithm: alg,
				KID:       kid,
			})
			kasCfg.Keyring = append(kasCfg.Keyring, CurrentKeyFor{
				Algorithm: alg,
				KID:       kid,
				Legacy:    true,
			})
		}
		deprecatedOrDefault(kasCfg.ECCertID, security.AlgorithmECP256R1)
		deprecatedOrDefault(kasCfg.RSACertID, security.AlgorithmRSA2048)
		// A lone ML-KEM key in the crypto provider is served as the current
		// key. It is never a legacy key: mlkem-wrapped KAOs always carry a
		// kid. With several, which is current must be set in the keyring;
		// picking one here would be random at each start.
		mlkemKIDs, _ := c.ListKIDsByAlgorithm(security.AlgorithmMLKEM1024)
		switch len(mlkemKIDs) {
		case 0:
		case 1:
			kasCfg.Keyring = append(kasCfg.Keyring, CurrentKeyFor{
				Algorithm: security.AlgorithmMLKEM1024,
				KID:       mlkemKIDs[0],
			})
		default:
			slog.Warn("several ML-KEM keys and no keyring; none is served as current until the keyring names one",
				slog.Any("kids", mlkemKIDs))
		}
	default:
		kasCfg.Keyring = append(kasCfg.Keyring, inferLegacyKeys(kasCfg.Keyring)...)
	}
}

func (kasCfg KASConfig) String() string {
	rootKeySummary := ""
	if kasCfg.RootKey != "" {
		rootKeySummary = fmt.Sprintf("[REDACTED len=%d]", len(kasCfg.RootKey))
	}

	return fmt.Sprintf(
		"KASConfig{Keyring:%v, ECCertID:%q, RSACertID:%q, RootKey:%s, KeyCacheExpiration:%s, ECTDFEnabled:%t, Preview:%+v, RegisteredKASURI:%q, EnforceDissem:%t, RequireDataAttributes:%t, AllowedAlgorithms:%v}",
		kasCfg.Keyring,
		kasCfg.ECCertID,
		kasCfg.RSACertID,
		rootKeySummary,
		kasCfg.KeyCacheExpiration,
		kasCfg.ECTDFEnabled,
		kasCfg.Preview,
		kasCfg.RegisteredKASURI,
		kasCfg.EnforceDissem,
		kasCfg.RequireDataAttributes,
		kasCfg.AllowedAlgorithms,
	)
}

func (kasCfg KASConfig) LogValue() slog.Value {
	rootKeyVal := ""
	if kasCfg.RootKey != "" {
		rootKeyVal = fmt.Sprintf("[REDACTED len=%d]", len(kasCfg.RootKey))
	}

	return slog.GroupValue(
		slog.Any("keyring", kasCfg.Keyring),
		slog.String("eccertid", kasCfg.ECCertID),
		slog.String("rsacertid", kasCfg.RSACertID),
		slog.String("root_key", rootKeyVal),
		slog.Duration("key_cache_expiration", kasCfg.KeyCacheExpiration),
		slog.Bool("ec_tdf_enabled", kasCfg.ECTDFEnabled),
		slog.Any("preview", kasCfg.Preview),
		slog.String("registered_kas_uri", kasCfg.RegisteredKASURI),
		slog.Bool("enforce_dissem", kasCfg.EnforceDissem),
		slog.Bool("require_data_attributes", kasCfg.RequireDataAttributes),
		slog.Any("allowed_algorithms", kasCfg.AllowedAlgorithms),
		slog.Any("takedowns", kasCfg.Takedowns),
	)
}

// If there exists *any* legacy keys, returns empty list.
// Otherwise, create a copy with legacy=true for all values
func inferLegacyKeys(keys []CurrentKeyFor) []CurrentKeyFor {
	for _, k := range keys {
		if k.Legacy {
			return nil
		}
	}
	l := make([]CurrentKeyFor, len(keys))
	for i, k := range keys {
		l[i] = k
		l[i].Legacy = true
	}
	return l
}
