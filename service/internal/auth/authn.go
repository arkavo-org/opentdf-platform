package auth

import (
	"context"
	"crypto"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strings"
	"time"

	"connectrpc.com/connect"
	"github.com/bmatcuk/doublestar"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"google.golang.org/grpc/metadata"

	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/authz"
)

var (
	// Set of allowed public endpoints that do not require authentication
	allowedPublicEndpoints = [...]string{
		// Well Known Configuration Endpoints
		"/wellknownconfiguration.WellKnownService/GetWellKnownConfiguration",
		"/.well-known/opentdf-configuration",
		// Public attribute discovery (file-backed policy provider): the
		// definitions the PDP evaluates against, served so attribute FQNs
		// dereference. Definitions are public metadata by design — access
		// to data is enforced at decision/rewrap time, not discovery.
		// Patterns are scoped to exactly the mounted routes; anything new
		// under /attr/ must NOT assume authentication.
		"/attributes",
		"/attributes/register",
		"/attr/*",
		"/attr/*/value/*",
		// KAS Public Key Endpoints
		"/kas.AccessService/PublicKey",
		"/kas.AccessService/LegacyPublicKey",
		// HealthZ
		"/healthz",
		"/grpc.health.v1.Health/Check",
	}
	// Routes which require reauthorization for IPC
	ipcReauthRoutes = [...]string{
		"/kas.AccessService/Rewrap",
	}
	// only asymmetric algorithms and no 'none'
	allowedSignatureAlgorithms = map[jwa.SignatureAlgorithm]bool{ //nolint:exhaustive // only asymmetric algorithms
		jwa.RS256: true,
		jwa.RS384: true,
		jwa.RS512: true,
		jwa.ES256: true,
		jwa.ES384: true,
		jwa.ES512: true,
		jwa.EdDSA: true,
		jwa.PS256: true,
		jwa.PS384: true,
		jwa.PS512: true,
	}

	// Exported error variables for client ID processing
	ErrClientIDClaimNotConfigured = errors.New("no client ID claim configured")
	ErrClientIDClaimNotFound      = errors.New("client ID claim not found")
	ErrClientIDClaimNotString     = errors.New("client ID claim is not a string")

	canonicalIPCHeaderClientID    = http.CanonicalHeaderKey("x-ipc-auth-client-id")
	canonicalIPCHeaderAccessToken = http.CanonicalHeaderKey("x-ipc-access-token")
)

// maxLoggedTextLen bounds a log field that may quote a request or a panic.
const maxLoggedTextLen = 256

const (
	refreshInterval = 15 * time.Minute
	dpopJWTType     = "dpop+jwt"
	ActionRead      = "read"
	ActionWrite     = "write"
	ActionDelete    = "delete"
	ActionUnsafe    = "unsafe"
	ActionOther     = "other"
)

// Authentication holds the access-token verifier and the openid configuration.
type Authentication struct {
	enforceDPoP bool
	// tokenVerifier validates inbound bearer tokens against the configured
	// IdP. Today this is always backed by a CWTVerifier (see
	// token_verifier.go); held as an interface so the verifier strategy can
	// evolve without touching the middleware.
	tokenVerifier AccessTokenVerifier
	// oidcConfiguration is the resolved AuthN config (issuer aligned to what
	// the IdP self-reports during discovery, audience/policy as configured).
	oidcConfiguration AuthNConfig
	// Casbin enforcer
	enforcer *Enforcer
	// Public Routes HTTP & gRPC
	publicRoutes []string
	// IPC Reauthorization Routes
	ipcReauthRoutes []string
	// Custom Logger
	logger *logger.Logger
	// dpopReplay remembers proof ids on key-bound tokens (cnf.jwk: a key
	// rendered from a COSE_Key, or an issuer's RFC 7800 key) so a captured
	// proof cannot be replayed while it is still acceptable.
	dpopReplay *dpopReplayCache

	// Used for testing
	_testCheckTokenFunc func(ctx context.Context, authHeader []string, dpopInfo receiverInfo, dpopHeader []string, actorHeader []string) (jwt.Token, context.Context, error)
}

// Creates new authN which is used to verify tokens for a set of given issuers
func NewAuthenticator(ctx context.Context, cfg Config, logger *logger.Logger, wellknownRegistration func(namespace string, config any) error) (*Authentication, error) {
	a := &Authentication{
		enforceDPoP: cfg.EnforceDPoP,
		logger:      logger,
		dpopReplay:  newDPoPReplayCache(time.Now),
	}

	tokenVerifier, oidcConfig, resolvedCfg, err := newTokenVerifier(ctx, cfg.AuthNConfig, a.logger)
	if err != nil {
		return nil, err
	}
	a.tokenVerifier = tokenVerifier

	roleProvider, err := resolveRoleProvider(ctx, cfg, logger)
	if err != nil {
		return nil, err
	}
	casbinConfig := CasbinConfig{
		PolicyConfig: cfg.Policy,
		RoleProvider: roleProvider,
	}
	logger.Info("initializing casbin enforcer")
	if a.enforcer, err = NewCasbinEnforcer(casbinConfig, a.logger); err != nil {
		return nil, fmt.Errorf("failed to initialize casbin enforcer: %w", err)
	}

	// Combine public routes
	a.publicRoutes = append(a.publicRoutes, cfg.PublicRoutes...)
	a.publicRoutes = append(a.publicRoutes, allowedPublicEndpoints[:]...)

	// Combine IPC reauthorization routes
	a.ipcReauthRoutes = append(ipcReauthRoutes[:], cfg.IPCReauthRoutes...)

	a.oidcConfiguration = resolvedCfg

	// Try an register oidc issuer to wellknown service but don't return an error if it fails
	if err := wellknownRegistration("platform_issuer", a.oidcConfiguration.Issuer); err != nil {
		logger.Warn("failed to register platform issuer", slog.Any("error", err))
	}

	var oidcConfigMap map[string]any

	// Create a map of the oidc configuration
	oidcConfigBytes, err := json.Marshal(oidcConfig)
	if err != nil {
		return nil, err
	}

	if err := json.Unmarshal(oidcConfigBytes, &oidcConfigMap); err != nil {
		return nil, err
	}

	if err := wellknownRegistration("idp", oidcConfigMap); err != nil {
		logger.Warn("failed to register platform idp information", slog.Any("error", err))
	}

	return a, nil
}

type receiverInfo struct {
	// Acceptable URIs of the request
	u []string
	// Allowed HTTP methods of the request
	m []string
	// Path of the request, for the log: no query, origin or host
	path string
}

func normalizeURL(o string, u *url.URL) string {
	// Currently this does not do a full normatlization
	ou, err := url.Parse(o)
	if err != nil {
		return u.String()
	}
	ou.Path = u.Path
	return ou.String()
}

// verifyTokenHandler is a http handler that verifies the token
func (a Authentication) MuxHandler(handler http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if slices.ContainsFunc(a.publicRoutes, a.isPublicRoute(r.URL.Path)) { //nolint:contextcheck // There is no way to pass a context here
			handler.ServeHTTP(w, r)
			return
		}

		dp := r.Header.Values("Dpop")
		actorHdr := r.Header.Values("X-Actor-Token")
		log := a.logger

		// Verify the token
		header := r.Header["Authorization"]
		if len(header) < 1 {
			http.Error(w, "missing authorization header", http.StatusUnauthorized)
			return
		}
		origin := r.Header.Get("Origin")
		if origin == "" {
			origin = r.Host
			if r.TLS != nil {
				origin = "https://" + strings.TrimSuffix(origin, ":443")
			} else {
				origin = "http://" + strings.TrimSuffix(origin, ":80")
			}
		}
		accessTok, ctx, err := a.checkToken(r.Context(), header, receiverInfo{
			u:    []string{normalizeURL(origin, r.URL)},
			m:    []string{r.Method},
			path: r.URL.Path,
		}, dp, actorHdr)
		if err != nil {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}

		clientID, err := a.getClientIDFromToken(ctx, accessTok)
		if err != nil {
			log.WarnContext(
				ctx,
				"could not determine client ID from token",
				slog.Any("err", err),
			)
		} else {
			log = log.
				With("client_id", clientID).
				With("configured_client_id_claim_name", a.oidcConfiguration.Policy.ClientIDClaim)
			ctx = ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctx, log, clientID)
		}

		// Check if the token is allowed to access the resource
		var action string
		switch r.Method {
		case http.MethodGet:
			action = ActionRead
		case http.MethodPost, http.MethodPut, http.MethodPatch:
			action = ActionWrite
		case http.MethodDelete:
			action = ActionDelete
		default:
			action = ActionUnsafe
		}
		roleReq := authz.RoleRequest{
			Issuer:   a.oidcConfiguration.Issuer,
			Resource: r.URL.Path,
			Action:   action,
		}
		if allow, err := a.enforcer.Enforce(ctx, accessTok, roleReq); err != nil {
			if errors.Is(err, ErrPermissionDenied) {
				log.WarnContext(
					ctx,
					"permission denied",
					slog.String("azp", accessTok.Subject()),
					slog.Any("error", err),
				)
				http.Error(w, "permission denied", http.StatusForbidden)
				return
			}
			http.Error(w, "internal server error", http.StatusInternalServerError)
			return
		} else if !allow {
			log.WarnContext(
				ctx,
				"permission denied",
				slog.String("azp", accessTok.Subject()),
			)
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}

		r = r.WithContext(ctx)
		handler.ServeHTTP(w, r)
	})
}

// UnaryServerInterceptor is a grpc interceptor that verifies the token in the metadata
func (a Authentication) ConnectUnaryServerInterceptor() connect.UnaryInterceptorFunc {
	interceptor := func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			// if the token is already in the context, skip the interceptor
			if ctxAuth.GetAccessTokenFromContext(ctx, a.logger) != nil {
				return next(ctx, req)
			}

			log := a.logger

			ri := receiverInfo{
				u:    []string{req.Spec().Procedure},
				m:    []string{http.MethodPost},
				path: req.Spec().Procedure,
			}

			// Interceptor Logic
			// Allow health checks and other public routes to pass through
			if slices.ContainsFunc(a.publicRoutes, a.isPublicRoute(req.Spec().Procedure)) { //nolint:contextcheck // There is no way to pass a context here
				return next(ctx, req)
			}

			header := req.Header()["Authorization"]
			if len(header) < 1 {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing authorization header"))
			}

			// parse the rpc method
			p := strings.Split(req.Spec().Procedure, "/")
			resource := path.Join(p[1], p[2])
			action := getAction(p[2])

			token, ctxWithJWK, err := a.checkToken(
				ctx,
				header,
				ri,
				req.Header()["Dpop"],
				req.Header()["X-Actor-Token"],
			)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			}

			clientID, err := a.getClientIDFromToken(ctxWithJWK, token)
			if err != nil {
				log.WarnContext(
					ctxWithJWK,
					"could not determine client ID from token",
					slog.Any("err", err),
				)
			} else {
				log = log.
					With("client_id", clientID).
					With("configured_client_id_claim_name", a.oidcConfiguration.Policy.ClientIDClaim)
				ctxWithJWK = ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctxWithJWK, log, clientID)
			}

			// Check if the token is allowed to access the resource
			roleReq := authz.RoleRequest{
				Issuer:   a.oidcConfiguration.Issuer,
				Resource: resource,
				Action:   action,
			}
			if allowed, err := a.enforcer.Enforce(ctxWithJWK, token, roleReq); err != nil {
				if errors.Is(err, ErrPermissionDenied) {
					log.WarnContext(
						ctxWithJWK,
						"permission denied",
						slog.String("azp", token.Subject()),
						slog.Any("error", err),
					)
					return nil, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
				}
				return nil, err
			} else if !allowed {
				log.WarnContext(ctxWithJWK, "permission denied", slog.String("azp", token.Subject()))
				return nil, connect.NewError(connect.CodePermissionDenied, errors.New("permission denied"))
			}

			return next(ctxWithJWK, req)
		})
	}
	return connect.UnaryInterceptorFunc(interceptor)
}

// IPCMetadataClientInterceptor transfers gRPC outgoing metadata to Connect request headers for IPC calls
func IPCMetadataClientInterceptor(log *logger.Logger) connect.UnaryInterceptorFunc {
	return connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			// Only apply to outgoing client requests
			if !req.Spec().IsClient {
				return next(ctx, req)
			}

			incoming := true
			clientID, err := ctxAuth.GetClientIDFromContext(ctx, incoming)
			if err != nil {
				// metadata will not always be found over IPC - log other errors
				if !errors.Is(err, ctxAuth.ErrNoMetadataFound) {
					log.ErrorContext(ctx, "IPCMetadataClientInterceptor", slog.Any("error", err))
				}
			} else {
				req.Header().Add(canonicalIPCHeaderClientID, clientID)
			}

			authToken := ctxAuth.GetRawAccessTokenFromContext(ctx, log)
			if authToken != "" {
				req.Header().Add(canonicalIPCHeaderAccessToken, authToken)
			}

			return next(ctx, req)
		})
	})
}

// IPCUnaryServerInterceptor is a grpc interceptor that:
// 1. verifies the token in the metadata
// 2. reauthorizes the token if the route is in the list
// 3. translates known IPC Connect request headers back to context metadata for downstream consumers
func (a Authentication) IPCUnaryServerInterceptor() connect.UnaryInterceptorFunc {
	interceptor := func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(
			ctx context.Context,
			req connect.AnyRequest,
		) (connect.AnyResponse, error) {
			incomingMD, hasIncoming := metadata.FromIncomingContext(ctx)

			// Transfer metadata from headers to context for IPC calls due to Connect/IPC limitations
			md := metadata.New(map[string]string{})
			if clientID := req.Header().Get(canonicalIPCHeaderClientID); clientID != "" {
				md.Set(ctxAuth.ClientIDKey, clientID)
			}
			if authToken := req.Header().Get(canonicalIPCHeaderAccessToken); authToken != "" {
				md.Set(ctxAuth.AccessTokenKey, authToken)
			}
			if hasIncoming {
				md = metadata.Join(md, incomingMD.Copy())
			}
			ctx = metadata.NewIncomingContext(ctx, md)

			nextCtx, err := a.ipcReauthCheck(ctx, req.Spec().Procedure, req.Header())
			if err != nil {
				return nil, err
			}
			return next(nextCtx, req)
		})
	}
	return connect.UnaryInterceptorFunc(interceptor)
}

// getAction returns the action based on the rpc name
func getAction(method string) string {
	switch {
	case strings.HasPrefix(method, "List") || strings.HasPrefix(method, "Get"):
		return ActionRead
	case strings.HasPrefix(method, "Create") || strings.HasPrefix(method, "Update") || strings.HasPrefix(method, "Assign"):
		return ActionWrite
	case strings.HasPrefix(method, "Delete") || strings.HasPrefix(method, "Remove") || strings.HasPrefix(method, "Deactivate"):
		return ActionDelete
	case strings.HasPrefix(method, "Unsafe"):
		return ActionUnsafe
	}
	return ActionOther
}

// checkToken verifies the credentials of a request. It logs a refusal, which
// the caller only learns as "unauthenticated": the reason, never the
// credentials.
func (a *Authentication) checkToken(ctx context.Context, authHeader []string, dpopInfo receiverInfo, dpopHeader []string, actorHeader []string) (jwt.Token, context.Context, error) {
	token, authCtx, err := a.verifyCredentials(ctx, authHeader, dpopInfo, dpopHeader, actorHeader)
	if err != nil {
		// The route and some reasons quote the request, so both are bounded.
		a.logger.WarnContext(ctx, "unauthenticated",
			slog.String("error", boundedText(err.Error(), maxLoggedTextLen)),
			slog.String("route", boundedText(dpopInfo.path, maxLoggedTextLen)),
		)
		return nil, nil, err
	}
	return token, authCtx, nil
}

// boundedText is s cut to at most limit bytes, marked when it was cut.
func boundedText(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "") + "..."
}

func (a *Authentication) verifyCredentials(ctx context.Context, authHeader []string, dpopInfo receiverInfo, dpopHeader []string, actorHeader []string) (jwt.Token, context.Context, error) {
	// Use the test function if it is set
	if a._testCheckTokenFunc != nil {
		return a._testCheckTokenFunc(ctx, authHeader, dpopInfo, dpopHeader, actorHeader)
	}

	var tokenRaw string

	// If we don't get a DPoP/Bearer token type, we can't proceed
	switch {
	case strings.HasPrefix(authHeader[0], "DPoP "):
		tokenRaw = strings.TrimPrefix(authHeader[0], "DPoP ")
	case strings.HasPrefix(authHeader[0], "Bearer "):
		tokenRaw = strings.TrimPrefix(authHeader[0], "Bearer ")
	default:
		// The header may be a token sent without its scheme: never quote it.
		return nil, nil, errors.New("not of type bearer or dpop")
	}

	if a.tokenVerifier == nil {
		return nil, nil, errors.New("access token verifier is not configured")
	}

	accessToken, err := a.tokenVerifier.VerifyAccessToken(ctx, tokenRaw)
	if err != nil {
		return nil, nil, err
	}

	// The audit actor is the verified token's subject, so there must be one.
	if accessToken.Subject() == "" {
		return nil, nil, errors.New("access token has no subject")
	}
	ctx = audit.ContextWithActorID(ctx, accessToken.Subject())

	// X-Actor-Token: carries a second token identifying the effective actor
	// making the request on behalf of the bearer token's subject (e.g. an
	// agent acting for a person). When present, it is verified with the same
	// token verifier used for the bearer, and its subject must appear in the
	// bearer token's `act` claim (a list of {"sub": "..."} entries). A
	// subject equal to the bearer's own is not a self-presentation
	// shortcut: an actor token is only meaningful for a distinct forwarder,
	// so that case is rejected unless `act` lists it (identity-plane end
	// state, amended 2026-08-28; arks enforces the same rule). An actor
	// token with no subject, or one that fails the `act` check, is
	// rejected. An absent header leaves behavior unchanged. See
	// ContextWithActorSubject (service/pkg/auth/context_auth.go) for how
	// the verified actor subject is carried forward for audit.
	var verifiedActorSub string
	if len(actorHeader) > 0 && actorHeader[0] != "" {
		actorRaw := actorHeader[0]
		actorTok, err := a.tokenVerifier.VerifyAccessToken(ctx, actorRaw)
		if err != nil {
			return nil, nil, fmt.Errorf("invalid actor token: %w", err)
		}
		actorSub := actorTok.Subject()
		if actorSub == "" {
			return nil, nil, errors.New("actor token has no subject")
		}
		if !actorAuthorized(accessToken, actorSub) {
			return nil, nil, errors.New("actor not authorized for this token")
		}
		verifiedActorSub = actorSub
	}

	_, tokenHasCNF := accessToken.Get("cnf")
	if !tokenHasCNF && !a.enforceDPoP {
		// this condition is not quite tight because it's possible that the `cnf` claim may
		// come from token introspection
		ctx = ctxAuth.ContextWithAuthNInfo(ctx, nil, accessToken, tokenRaw)
		if verifiedActorSub != "" {
			ctx = ctxAuth.ContextWithActorSubject(ctx, verifiedActorSub)
		}
		return accessToken, ctx, nil
	}
	dpopKey, _, err := a.validateDPoP(accessToken, tokenRaw, dpopInfo, dpopHeader)
	if err != nil {
		return nil, nil, err
	}
	ctx = ctxAuth.ContextWithAuthNInfo(ctx, dpopKey, accessToken, tokenRaw)
	if verifiedActorSub != "" {
		ctx = ctxAuth.ContextWithActorSubject(ctx, verifiedActorSub)
	}
	return accessToken, ctx, nil
}

// actorAuthorized reports whether actorSub is permitted to act on behalf of
// the subject of tok, per the RFC 8693-style `act` claim: a list of
// {"sub": "..."} entries. The claim arrives via jwx's generic JSON decoding
// as []any of map[string]any, so any other shape — missing, empty,
// wrong-typed, or an entry with a missing/empty/non-string `sub` — is
// treated defensively as NOT authorizing that actor.
func actorAuthorized(tok jwt.Token, actorSub string) bool {
	if actorSub == "" {
		return false
	}
	raw, ok := tok.PrivateClaims()["act"]
	if !ok {
		return false
	}
	entries, ok := raw.([]any)
	if !ok {
		return false
	}
	for _, entry := range entries {
		m, isMap := entry.(map[string]any)
		if !isMap {
			continue
		}
		sub, isString := m["sub"].(string)
		if !isString || sub == "" {
			continue
		}
		if sub == actorSub {
			return true
		}
	}
	return false
}

// validateDPoP checks the proof against the token's cnf and returns the
// proof key, and whether the key-bound rules (cnf.jwk: algorithm matches
// key, single-use jti) applied rather than the cnf.jkt thumbprint check.
func (a Authentication) validateDPoP(accessToken jwt.Token, acessTokenRaw string, dpopInfo receiverInfo, headers []string) (jwk.Key, bool, error) {
	if len(headers) != 1 {
		return nil, false, fmt.Errorf("got %d dpop headers, should have 1", len(headers))
	}
	dpopHeader := headers[0]

	cnf, ok := accessToken.Get("cnf")
	if !ok {
		return nil, false, errors.New("missing `cnf` claim in access token")
	}

	cnfDict, ok := cnf.(map[string]interface{})
	if !ok {
		return nil, false, errors.New("got `cnf` in an invalid format")
	}

	jkt, keyBound, err := dpopBinding(cnfDict)
	if err != nil {
		return nil, false, err
	}

	dpop, err := jws.Parse([]byte(dpopHeader))
	if err != nil {
		return nil, false, errors.New("invalid DPoP JWT")
	}
	if len(dpop.Signatures()) != 1 {
		return nil, false, fmt.Errorf("expected one signature on DPoP JWT, got %d", len(dpop.Signatures()))
	}
	sig := dpop.Signatures()[0]
	protectedHeaders := sig.ProtectedHeaders()
	if protectedHeaders.Type() != dpopJWTType {
		return nil, false, fmt.Errorf("invalid typ on DPoP JWT: %v", protectedHeaders.Type())
	}

	if _, exists := allowedSignatureAlgorithms[protectedHeaders.Algorithm()]; !exists {
		return nil, false, fmt.Errorf("unsupported algorithm specified: %v", protectedHeaders.Algorithm())
	}

	dpopKey := protectedHeaders.JWK()
	if dpopKey == nil {
		return nil, false, errors.New("JWK missing in DPoP JWT")
	}

	isPrivate, err := jwk.IsPrivateKey(dpopKey)
	if err != nil {
		return nil, false, fmt.Errorf("invalid DPoP key field: %w", err)
	}

	if isPrivate {
		return nil, false, errors.New("cannot use a private key for DPoP")
	}

	thumbprint, err := dpopKey.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, false, fmt.Errorf("couldn't compute thumbprint for key in `jwk` in DPoP JWT: %w", err)
	}

	thumbprintStr := base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(thumbprint)
	if thumbprintStr != jkt {
		return nil, false, errors.New("the `jkt` from the DPoP JWT didn't match the thumbprint from the access token")
	}
	if keyBound {
		if err := proofAlgorithmMatchesKey(protectedHeaders.Algorithm(), dpopKey); err != nil {
			return nil, false, err
		}
	}

	// at this point we have the right key because its thumbprint matches the `jkt` claim
	// in the validated access token
	parseOpts := []jwt.ParseOption{jwt.WithKey(protectedHeaders.Algorithm(), dpopKey)}
	if keyBound {
		// A key-bound token may originate from a device without a real-time
		// clock, whose clock can run ahead. Accept an iat up to
		// server.auth.skew in the future; the jkt path keeps jwx's
		// zero-skew default.
		parseOpts = append(parseOpts, jwt.WithAcceptableSkew(a.oidcConfiguration.TokenSkew))
	}
	dpopToken, err := jwt.Parse([]byte(dpopHeader), parseOpts...)
	if err != nil {
		return nil, false, fmt.Errorf("failed to verify signature on DPoP JWT: %w", err)
	}

	issuedAt := dpopToken.IssuedAt()
	if issuedAt.IsZero() {
		return nil, false, errors.New("missing `iat` claim in the DPoP JWT")
	}

	// One reading decides both expiry and replay, so a proof cannot be live
	// for one and expired for the other.
	now := time.Now()
	if issuedAt.Add(a.oidcConfiguration.DPoPSkew).Before(now) {
		return nil, false, errors.New("the DPoP JWT has expired")
	}
	// The access token verifier judged exp earlier, on its own clock. A
	// key-bound proof's replay entry lives no longer than exp + skew, so on
	// this reading the token must still be inside that bound, or a replay
	// could find its entry already expired.
	if keyBound && tokenExpired(accessToken.Expiration(), a.oidcConfiguration.TokenSkew, now) {
		return nil, false, errors.New("the access token has expired")
	}

	htma, ok := dpopToken.Get("htm")
	if !ok {
		return nil, false, errors.New("`htm` claim missing in DPoP JWT")
	}
	htm, ok := htma.(string)
	if !ok {
		return nil, false, errors.New("`htm` claim invalid format in DPoP JWT")
	}

	if !slices.Contains(dpopInfo.m, htm) {
		return nil, false, fmt.Errorf("incorrect `htm` claim in DPoP JWT; received [%v], but should match [%v]", htm, dpopInfo.m)
	}

	htua, ok := dpopToken.Get("htu")
	if !ok {
		return nil, false, errors.New("`htu` claim missing in DPoP JWT")
	}
	htu, ok := htua.(string)
	if !ok {
		return nil, false, errors.New("`htu` claim invalid format in DPoP JWT")
	}

	if !slices.Contains(dpopInfo.u, htu) {
		return nil, false, errors.New("incorrect `htu` claim in DPoP JWT") // the URLs may hold a query or credentials
	}

	ath, ok := dpopToken.Get("ath")
	if !ok {
		return nil, false, errors.New("missing `ath` claim in DPoP JWT")
	}

	h := sha256.New()
	h.Write([]byte(acessTokenRaw))
	if ath != base64.URLEncoding.WithPadding(base64.NoPadding).EncodeToString(h.Sum(nil)) {
		return nil, false, errors.New("incorrect `ath` claim in DPoP JWT")
	}
	if keyBound {
		if err := a.claimProofID(dpopToken, accessToken.Expiration(), thumbprintStr, now); err != nil {
			return nil, false, err
		}
	}
	return dpopKey, keyBound, nil
}

func (a Authentication) isPublicRoute(path string) func(string) bool {
	return func(route string) bool {
		matched, err := doublestar.Match(route, path)
		if err != nil {
			a.logger.Warn("error matching route",
				slog.String("route", route),
				slog.String("path", path),
				slog.Any("error", err),
			)
			return false
		}
		a.logger.Trace("matching route",
			slog.String("route", route),
			slog.String("path", path),
			slog.Bool("matched", matched),
		)
		return matched
	}
}

func (a Authentication) ipcReauthCheck(ctx context.Context, path string, header http.Header) (context.Context, error) {
	for _, route := range a.ipcReauthRoutes {
		reqPath := path
		if reqPath == route {
			// Extract the token from the request
			authHeader := header["Authorization"]
			if len(authHeader) < 1 {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("missing authorization header"))
			}

			// Validate the token and create a JWT token
			token, ctxWithJWK, err := a.checkToken(ctx, authHeader, receiverInfo{
				u:    []string{path},
				m:    []string{http.MethodPost},
				path: path,
			}, header["Dpop"], header["X-Actor-Token"])
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			}

			// Return the next context with the token
			clientID, err := a.getClientIDFromToken(ctxWithJWK, token)
			if err != nil {
				return nil, connect.NewError(connect.CodeUnauthenticated, errors.New("unauthenticated"))
			}
			return ctxAuth.EnrichIncomingContextMetadataWithAuthn(ctxWithJWK, a.logger, clientID), nil
		}
	}
	return ctx, nil
}

// getClientIDFromToken returns the client ID from the token if found (dot notation)
func (a *Authentication) getClientIDFromToken(ctx context.Context, tok jwt.Token) (string, error) {
	clientIDClaim := a.oidcConfiguration.Policy.ClientIDClaim
	if clientIDClaim == "" {
		return "", ErrClientIDClaimNotConfigured
	}
	claimsMap, err := tok.AsMap(ctx)
	if err != nil {
		return "", fmt.Errorf("failed to parse token as a map and find claim at [%s]: %w", clientIDClaim, err)
	}
	found := dotNotation(claimsMap, clientIDClaim)
	if found == nil {
		return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotFound, clientIDClaim)
	}
	clientID, isString := found.(string)
	if !isString {
		return "", fmt.Errorf("%w at [%s]", ErrClientIDClaimNotString, clientIDClaim)
	}
	return clientID, nil
}
