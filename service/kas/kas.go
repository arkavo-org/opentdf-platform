package kas

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"strings"

	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/protocol/go/kas/kasconnect"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/kas/access"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/opentdf/platform/service/trust"
)

func OnConfigUpdate(p *access.Provider) serviceregistry.OnConfigUpdateHook {
	return func(ctx context.Context, cfg config.ServiceConfig) error {
		kasCfg, err := access.DecodeKASConfig(cfg)
		if err != nil {
			return fmt.Errorf("invalid kas cfg [%v] %w", cfg, err)
		}

		p.ApplyConfig(kasCfg, p.SecurityConfig())
		p.Logger.TraceContext(ctx, "kas config reloaded")

		return nil
	}
}

// Option configures the KAS at registration.
type Option func(*access.Provider)

// WithRewrapChecks adds checks the KAS runs on every rewrap request before it
// unwraps any key, in the order given. See access.RewrapCheck.
func WithRewrapChecks(checks ...access.RewrapCheck) Option {
	return func(p *access.Provider) {
		p.RewrapChecks = append(p.RewrapChecks, checks...)
	}
}

func NewRegistration(opts ...Option) *serviceregistry.Service[kasconnect.AccessServiceHandler] {
	p := new(access.Provider)
	for _, opt := range opts {
		opt(p)
	}
	onConfigUpdate := OnConfigUpdate(p)
	var takedowns *access.TakedownList
	svc := &serviceregistry.Service[kasconnect.AccessServiceHandler]{
		ServiceOptions: serviceregistry.ServiceOptions[kasconnect.AccessServiceHandler]{
			Namespace:      "kas",
			ServiceDesc:    &kaspb.AccessService_ServiceDesc,
			ConnectRPCFunc: kasconnect.NewAccessServiceHandler,
			OnConfigUpdate: onConfigUpdate,
			RegisterFunc: func(srp serviceregistry.RegistrationParams) (kasconnect.AccessServiceHandler, serviceregistry.HandlerServer) {
				kasCfg, err := access.DecodeKASConfig(srp.Config)
				if err != nil {
					panic(fmt.Errorf("invalid kas cfg [%v] %w", srp.Config, err))
				}

				var cacheClient *cache.Cache
				if kasCfg.KeyCacheExpiration != 0 {
					var err error
					cacheClient, err = srp.NewCacheClient(cache.Options{
						Expiration: kasCfg.KeyCacheExpiration,
					})
					if err != nil {
						panic(err)
					}
				}

				var kmgrs []string

				if kasCfg.Preview.KeyManagement {
					srp.Logger.Info("preview feature: key management is enabled")

					kasURL, err := determineKASURL(srp, kasCfg)
					if err != nil {
						panic(fmt.Errorf("failed to determine KAS URL: %w", err))
					}

					srp.Logger.Debug("determined KAS URL", slog.String("kas_url", kasURL.String()))

					// Configure new delegation service
					p.KeyDelegator = trust.NewDelegatingKeyService(NewPlatformKeyIndexer(srp.SDK, kasURL.String(), srp.Logger), srp.Logger, cacheClient)
					for _, manager := range srp.KeyManagerCtxFactories {
						p.KeyDelegator.RegisterKeyManagerCtx(manager.Name, manager.Factory)
						kmgrs = append(kmgrs, manager.Name)
					}

					// Register Basic Key Manager
					p.KeyDelegator.RegisterKeyManagerCtx(security.BasicManagerName, func(_ context.Context, opts *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
						bm, err := security.NewBasicManager(opts.Logger, opts.Cache, kasCfg.RootKey)
						if err != nil {
							return nil, err
						}
						return bm, nil
					})
					kmgrs = append(kmgrs, security.BasicManagerName)
					// Explicitly set the default manager for session key generation.
					// This should be configurable, e.g., defaulting to BasicManager or an HSM if available.
					p.KeyDelegator.SetDefaultMode(security.BasicManagerName, "", nil) // Example: default to BasicManager
				} else {
					// Set up both the legacy CryptoProvider and the new SecurityProvider
					kasCfg.UpgradeMapToKeyring(srp.OTDF.CryptoProvider)
					p.CryptoProvider = srp.OTDF.CryptoProvider //nolint:staticcheck // Legacy field retained during migration.

					inProcessService := initSecurityProviderAdapter(p.CryptoProvider, kasCfg, srp.Logger) //nolint:staticcheck // Legacy field retained during migration.

					p.KeyDelegator = trust.NewDelegatingKeyService(inProcessService, srp.Logger, nil)
					p.KeyDelegator.RegisterKeyManagerCtx(inProcessService.Name(), func(_ context.Context, _ *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) {
						return inProcessService, nil
					})
					// Set default for non-key-management mode
					p.KeyDelegator.SetDefaultMode(inProcessService.Name(), "", nil)
					kmgrs = append(kmgrs, inProcessService.Name())
				}
				srp.Logger.Info("kas registered trust.KeyManagers", slog.Any("key_managers", kmgrs))

				p.SDK = srp.SDK
				p.Logger = srp.Logger
				p.ApplyConfig(kasCfg, srp.Security)
				p.Tracer = srp.Tracer

				srp.Logger.Debug("kas config", slog.Any("config", kasCfg))

				takedowns = startTakedowns(p, kasCfg.Takedowns, srp.Logger)

				if err := srp.RegisterReadinessCheck("kas", p.IsReady); err != nil {
					srp.Logger.Error("failed to register kas readiness check", slog.String("error", err.Error()))
				}

				if err := registerKASWellKnown(srp, kasCfg); err != nil {
					srp.Logger.Warn("failed to register kas wellknown config", slog.Any("error", err))
				}

				return p, nil
			},
		},
	}
	svc.Close = func() {
		if takedowns != nil {
			takedowns.Stop()
		}
	}
	return svc
}

// startTakedowns starts the takedown list when a table is configured and
// logs whether takedowns are on. It never blocks startup: the first load
// runs in the background, and until it succeeds rewrap refuses every key
// access object.
func startTakedowns(p *access.Provider, cfg access.TakedownsConfig, l *logger.Logger) *access.TakedownList {
	if !cfg.Enabled() {
		l.Info("kas takedowns off")
		return nil
	}
	list, err := p.StartTakedowns(context.Background(), cfg)
	if err != nil {
		l.Error("kas takedowns failed to start", slog.Any("error", err))
		return nil
	}
	l.Info(
		"kas takedowns on",
		slog.String("table", cfg.Table),
		slog.String("region", cfg.Region),
		slog.Duration("refresh", cfg.RefreshInterval()),
		slog.Duration("stale_alarm", cfg.StaleAlarmAfter()),
	)
	return list
}

// registerKASWellKnown publishes a "kas" namespace in the platform's
// well-known configuration so SDKs can discover the KAS URL, public-key
// and rewrap endpoints, and supported key algorithms without out-of-band
// configuration. Mirrors the registration pattern used by health/idp.
//
// The "algorithms" list excludes entries flagged legacy: true, since those
// describe alternate key formats already covered by their non-legacy
// sibling under the same kid. Returns nil if the registrar isn't wired up
// (modes that skip the well-known service entirely).
func registerKASWellKnown(srp serviceregistry.RegistrationParams, kasCfg access.KASConfig) error {
	if srp.WellKnownConfig == nil {
		return nil
	}
	kasURL, err := determineKASURL(srp, kasCfg)
	if err != nil {
		return fmt.Errorf("could not determine KAS URL: %w", err)
	}
	base := strings.TrimRight(kasURL.String(), "/")

	// structpb.NewStruct (used by the wellknown HTTP handler to serialize
	// the aggregate map) accepts []any for nested slices but rejects []string,
	// so build the algorithm list as []any.
	seen := map[string]struct{}{}
	algs := make([]any, 0, len(kasCfg.Keyring))
	for _, k := range kasCfg.Keyring {
		if k.Legacy || k.Algorithm == "" {
			continue
		}
		// With key management on, the key index can't serve ML-KEM keys.
		if k.Algorithm == security.AlgorithmMLKEM1024 && (!kasCfg.Preview.MLKEMTDFEnabled || kasCfg.Preview.KeyManagement) {
			continue
		}
		if _, ok := seen[k.Algorithm]; ok {
			continue
		}
		seen[k.Algorithm] = struct{}{}
		algs = append(algs, k.Algorithm)
	}

	return srp.WellKnownConfig("kas", map[string]any{
		"uri":                    base,
		"public_key_url":         base + "/kas/v2/kas_public_key",
		"connect_public_key_url": base + "/kas.AccessService/PublicKey",
		"rewrap_url":             base + "/kas/v2/rewrap",
		"connect_rewrap_url":     base + "/kas.AccessService/Rewrap",
		"algorithms":             algs,
	})
}

// registerKASWellKnown publishes a "kas" namespace in the platform's
// well-known configuration so SDKs can discover the KAS URL, public-key
// and rewrap endpoints, and supported key algorithms without out-of-band
// configuration. Mirrors the registration pattern used by health/idp.
//
// The "algorithms" list excludes entries flagged legacy: true, since those
// describe alternate key formats already covered by their non-legacy
// sibling under the same kid. Returns nil if the registrar isn't wired up
// (modes that skip the well-known service entirely).
func registerKASWellKnown(srp serviceregistry.RegistrationParams, kasCfg access.KASConfig) error {
	if srp.WellKnownConfig == nil {
		return nil
	}
	kasURL, err := determineKASURL(srp, kasCfg)
	if err != nil {
		return fmt.Errorf("could not determine KAS URL: %w", err)
	}
	base := strings.TrimRight(kasURL.String(), "/")

	seen := map[string]struct{}{}
	algs := make([]string, 0, len(kasCfg.Keyring))
	for _, k := range kasCfg.Keyring {
		if k.Legacy || k.Algorithm == "" {
			continue
		}
		if _, ok := seen[k.Algorithm]; ok {
			continue
		}
		seen[k.Algorithm] = struct{}{}
		algs = append(algs, k.Algorithm)
	}

	return srp.WellKnownConfig("kas", map[string]any{
		"uri":                    base,
		"public_key_url":         base + "/kas/v2/kas_public_key",
		"connect_public_key_url": base + "/kas.AccessService/PublicKey",
		"rewrap_url":             base + "/kas/v2/rewrap",
		"connect_rewrap_url":     base + "/kas.AccessService/Rewrap",
		"algorithms":             algs,
	})
}

func determineKASURL(srp serviceregistry.RegistrationParams, kasCfg access.KASConfig) (*url.URL, error) {
	if kasCfg.RegisteredKASURI != "" {
		srp.Logger.Debug("using registered KAS URL", slog.String("kas_url", kasCfg.RegisteredKASURI))
		kasURL, err := url.Parse(kasCfg.RegisteredKASURI)
		if err != nil {
			return nil, fmt.Errorf("invalid kas address [%s] %w", kasCfg.RegisteredKASURI, err)
		}
		return kasURL, nil
	}

	srp.Logger.Debug("no registered KAS URL found, determining based on configuration")

	// Determine KAS URL based on public hostname and server's listening port/scheme
	kasHost := srp.OTDF.PublicHostname
	serverAddr := srp.OTDF.HTTPServer.Addr

	// Extract port from serverAddr
	// serverAddr is typically in "host:port" or ":port" format
	_, port, err := net.SplitHostPort(serverAddr)
	if err != nil {
		// If SplitHostPort fails, it might be because serverAddr is just ":port"
		if strings.HasPrefix(serverAddr, ":") {
			port = strings.TrimPrefix(serverAddr, ":")
		} else {
			// Or if serverAddr is invalid or unexpected format
			return nil, fmt.Errorf("could not extract port from KAS server address '%s': %w", serverAddr, err)
		}
	}

	if kasHost == "" {
		// Fallback if PublicHostname is not configured
		hostFromServerAddr, _, _ := net.SplitHostPort(serverAddr) // Error already handled for port
		if hostFromServerAddr != "" && hostFromServerAddr != "0.0.0.0" {
			kasHost = hostFromServerAddr
		} else {
			// Default to localhost if listening on all interfaces or host is not specified in Addr
			kasHost = "localhost"
		}
	}

	scheme := "http"
	if srp.OTDF.HTTPServer.TLSConfig != nil {
		scheme = "https"
	}

	kasURLString := fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(kasHost, port))

	kasURL, err := url.Parse(kasURLString)
	if err != nil {
		return nil, fmt.Errorf("invalid kas address [%s] %w", kasURLString, err)
	}

	return kasURL, nil
}

func initSecurityProviderAdapter(cryptoProvider *security.StandardCrypto, kasCfg access.KASConfig, l *logger.Logger) trust.KeyService {
	var defaults []string
	var legacies []string
	for _, key := range kasCfg.Keyring {
		if key.Legacy {
			legacies = append(legacies, key.KID)
		} else {
			defaults = append(defaults, key.KID)
		}
	}
	if len(defaults) == 0 && len(legacies) == 0 {
		for _, alg := range []string{security.AlgorithmECP256R1, security.AlgorithmRSA2048} {
			kid := cryptoProvider.FindKID(alg)
			if kid != "" {
				defaults = append(defaults, kid)
			} else {
				l.Warn("no default key found for algorithm", slog.String("algorithm", alg))
			}
		}
	}

	return security.NewSecurityProviderAdapter(cryptoProvider, defaults, legacies)
}
