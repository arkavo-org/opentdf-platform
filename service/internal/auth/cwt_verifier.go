// Package auth — CWT subject-token verifier for the RFC 8693 token-exchange
// endpoint at /v2/authorization/token.
//
// The verifier accepts base64url-encoded RFC 8392 CWTs (COSE_Sign1 over CBOR,
// ES256 or ML-DSA-87) issued by an IdP that publishes its signing keys at a
// /.well-known/cose-keys endpoint (RFC 9052 COSE Key Set in CBOR). It
// verifies the signature, validates the standard claims (iss / aud / exp /
// nbf), and returns:
//
//  1. A `jwt.Token` populated from the verified CWT claims, used by the RAR
//     endpoint for subject and audit-context extraction. CWT integer label
//     claims (1=iss, 2=sub, 3=aud, 4=exp, 5=nbf, 6=iat, 7=cti) are mapped to
//     their JWT-equivalent string keys; arkavo-rs text-label custom claims
//     are passed through unchanged.
//
//  2. An *unsigned* JWT serialization (`alg=none`) of the same claims. The
//     downstream claims-mode ERS calls `jwt.ParseString(..., WithVerify(false),
//     WithValidate(false))` to extract claims — it does not re-verify — so an
//     unsigned representation is a safe and cheap bridge. The RAR endpoint
//     has already enforced trust on the CWT signature.
//
// A token must name its key by kid in the protected header, leave the
// unprotected header empty and carry a numeric exp.
//
// Refresh and caching of the COSE Key Set is bounded by CacheTTL: a key the
// IdP stops listing stops verifying within it.
package auth

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"runtime/debug"
	"strconv"
	"sync"
	"time"

	"github.com/fxamacker/cbor/v2"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/veraison/go-cose"
	"golang.org/x/sync/singleflight"

	"github.com/opentdf/platform/service/logger"
)

// CWT integer claim labels (RFC 8392 §4) and other small constants. Centralized
// to keep the per-label switch readable and to silence the magic-number lint.
const (
	cwtLabelIss = 1
	cwtLabelSub = 2
	cwtLabelAud = 3
	cwtLabelExp = 4
	cwtLabelNbf = 5
	cwtLabelIat = 6
	cwtLabelCti = 7
	cwtLabelCnf = 8

	// COSE Key Set labels: RFC 9052 §7 for EC2 keys, RFC 9964 for AKP keys.
	coseKeyLabelKty = 1
	coseKeyLabelKid = 2
	coseKeyLabelAlg = 3
	coseKeyLabelCrv = -1
	coseKeyLabelX   = -2
	coseKeyLabelY   = -3
	coseKeyLabelPub = -1
	coseKtyEC2      = 2
	coseKtyAKP      = 7
	coseCrvP256     = 1

	// CWT CBOR tag (RFC 8392 §6) is encoded as the 2-byte prefix 0xd8, 0x3d.
	cwtCBORTagHeaderLen = 2

	// loggedKidLen is how many bytes of a kid the refresh log shows.
	loggedKidLen = 8

	// The algorithms the verifier supports, by their COSE names.
	algorithmES256     = "ES256"
	algorithmMLDSA87   = "ML-DSA-87"
	defaultCWTCacheTTL = 10 * time.Minute

	// Limits on fetching the key set. An ML-DSA-87 entry is about 2.7 KB.
	keySetFetchTimeout = 5 * time.Second
	keySetFetchBackoff = time.Second
	// maxLoggedStackLen bounds the stack logged for a panic.
	maxLoggedStackLen = 8 << 10
	maxKeySetLen      = 16 << 10

	// mldsaKidLen is an ML-DSA-87 key's kid length: a SHA-256 thumbprint.
	mldsaKidLen = 32

	// maxSkippedReported is how many unusable key-set entries are described.
	maxSkippedReported = 8

	// coseAlgorithmMLDSA87 is ML-DSA-87 (RFC 9964), which go-cose doesn't name.
	coseAlgorithmMLDSA87 = cose.Algorithm(-50)
)

// CWTSubjectTokenVerifier verifies a CWT subject token presented to the RAR
// endpoint. Returns the verified claims as a jwt.Token (for the RAR
// endpoint's own use) and an unsigned-JWT string suitable for the
// claims-mode ERS to parse.
type CWTSubjectTokenVerifier interface {
	VerifyCWTSubjectToken(ctx context.Context, subjectToken string) (jwt.Token, string, error)
}

// CWTVerifierConfig is the verifier's runtime configuration. Mirrors the
// authorization-service config struct of the same name but lives here so
// the auth package has no dependency on the authorization package.
type CWTVerifierConfig struct {
	COSEKeysURL string
	Issuer      string
	Audience    string
	// Algorithm, when set, is the only one accepted: "ES256" or "ML-DSA-87".
	// Empty accepts both, each token under its key's own algorithm.
	Algorithm string
	CacheTTL  time.Duration // how long to cache the fetched key set
	// HTTPClient is overridable for tests. Defaults to http.DefaultClient.
	HTTPClient *http.Client
}

// CWTVerifier is the concrete CWTSubjectTokenVerifier implementation.
type CWTVerifier struct {
	cfg CWTVerifierConfig
	log *logger.Logger

	mu        sync.RWMutex
	cachedAt  time.Time
	cachedSet []coseVerificationKey
	failedAt  time.Time // the last fetch failure, zero after a success
	fetchErr  error

	fetch singleflight.Group // at most one fetch at a time
}

// NewCWTVerifier constructs a verifier from config. Performs an eager fetch
// of the COSE Key Set so misconfiguration fails fast at startup. Errors are
// not fatal for the cache (the verifier will retry on demand) but invalid
// algorithms or empty issuer/audience are.
func NewCWTVerifier(ctx context.Context, cfg CWTVerifierConfig, log *logger.Logger) (*CWTVerifier, error) {
	if cfg.COSEKeysURL == "" {
		return nil, errors.New("cwt verifier: cose_keys_url is required")
	}
	if cfg.Issuer == "" {
		return nil, errors.New("cwt verifier: issuer is required")
	}
	if cfg.Audience == "" {
		return nil, errors.New("cwt verifier: audience is required")
	}
	switch cfg.Algorithm {
	case "", algorithmES256, algorithmMLDSA87:
	default:
		return nil, fmt.Errorf("cwt verifier: unsupported algorithm %q (ES256 or ML-DSA-87)", cfg.Algorithm)
	}
	if cfg.CacheTTL <= 0 {
		cfg.CacheTTL = defaultCWTCacheTTL
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = http.DefaultClient
	}

	v := &CWTVerifier{cfg: cfg, log: log}
	// Eager fetch — if the URL is unreachable we want startup to log it; an
	// error here doesn't prevent the verifier from being constructed because
	// the cache is refreshed lazily on first use, but we surface the warning.
	if _, err := v.keys(ctx); err != nil && log != nil {
		log.WarnContext(ctx, "initial COSE key set fetch failed; will retry on first verification",
			slog.String("url", cfg.COSEKeysURL),
			slog.Any("error", err),
		)
	}
	return v, nil
}

// VerifyAccessToken satisfies AccessTokenVerifier so *CWTVerifier can serve
// as the inbound bearer-token verifier for the auth middleware. The
// unsigned-JWT string returned by VerifyCWTSubjectToken is only useful at
// the RAR-endpoint boundary (which bridges to the claims-mode ERS); for
// bearer auth on every other request we only need the jwt.Token.
func (v *CWTVerifier) VerifyAccessToken(ctx context.Context, tokenRaw string) (jwt.Token, error) {
	tok, _, err := v.VerifyCWTSubjectToken(ctx, tokenRaw)
	return tok, err
}

// decodeSign1FromToken base64-decodes tokenRaw and parses the result as a
// COSE_Sign1 message, WITHOUT verifying its signature. It accepts unpadded
// base64url (RFC 4648 §5), falling back to padded standard base64
// (RFC 4648 §4) for clients that pad; it does not accept padded base64url.
// The decoded bytes may hold either a CBOR-tagged (#61 CWT wrapper around a
// tagged #18 COSE_Sign1) or untagged COSE_Sign1.
func decodeSign1FromToken(tokenRaw string) (*cose.Sign1Message, error) {
	raw, err := base64.RawURLEncoding.DecodeString(tokenRaw)
	if err != nil {
		// Some clients pad. Accept either form.
		raw, err = base64.StdEncoding.DecodeString(tokenRaw)
		if err != nil {
			return nil, fmt.Errorf("cwt: token is not valid base64: %w", err)
		}
	}

	// CWTs may be wrapped in CBOR tag #61 (RFC 8392 §6); strip the 2-byte
	// tag header if present so go-cose sees the bare COSE_Sign1.
	if len(raw) >= cwtCBORTagHeaderLen && raw[0] == 0xd8 && raw[1] == 0x3d {
		raw = raw[cwtCBORTagHeaderLen:]
	}

	// RFC 8392 §6 lets the inner message be either a tagged COSE_Sign1
	// (tag 18) or an untagged COSE_Sign1 array. Go's veraison/go-cose
	// splits these into two types — Sign1Message wants the tag, while
	// UntaggedSign1Message wants the bare array. Try tagged first (matches
	// our own test fixtures) and fall back to untagged (matches what
	// coset's `sign1.to_vec()` emits, used by authnz-rs).
	var msg cose.Sign1Message
	if err := msg.UnmarshalCBOR(raw); err != nil {
		var untagged cose.UntaggedSign1Message
		if uErr := untagged.UnmarshalCBOR(raw); uErr != nil {
			return nil, fmt.Errorf("cwt: not a COSE_Sign1 (tagged: %w; untagged: %w)", err, uErr)
		}
		msg = cose.Sign1Message(untagged)
	}
	return &msg, nil
}

// VerifyCWTClaims verifies the base64url-encoded CWT (signature against the
// cached COSE key set, then iss / aud / exp / nbf) and returns the verified
// claims as a map, the shape DecodeClaimsFromToken gives.
func (v *CWTVerifier) VerifyCWTClaims(ctx context.Context, token string) (map[string]any, error) {
	msg, err := decodeSign1FromToken(token)
	if err != nil {
		return nil, err
	}

	// A content type marks a token minted for one verifier (the owner-KAS
	// token, a game-server token). Identity's verifier refuses any; so does
	// this one, so audience is never the only thing keeping a typed token out.
	_, typedProtected := msg.Headers.Protected[cose.HeaderLabelContentType]
	_, typedUnprotected := msg.Headers.Unprotected[cose.HeaderLabelContentType]
	if typedProtected || typedUnprotected {
		return nil, errors.New("cwt: token carries a content type; typed tokens are not accepted")
	}
	// RFC 9052 §3.1: a message marking a header critical is refused by a
	// verifier that doesn't process it. This one processes none.
	if _, ok := msg.Headers.Protected[cose.HeaderLabelCritical]; ok {
		return nil, errors.New("cwt: critical headers are not supported")
	}

	// The key is the one the signed header names, never a guess, and nothing
	// unsigned is read. Checked before the key set, which may need a fetch.
	kid, _ := msg.Headers.Protected[cose.HeaderLabelKeyID].([]byte)
	if len(kid) == 0 {
		return nil, errors.New("cwt: token names no key in its protected header")
	}
	if len(msg.Headers.Unprotected) > 0 {
		return nil, errors.New("cwt: token has an unprotected header; none is accepted")
	}

	keys, err := v.keys(ctx)
	if err != nil {
		return nil, fmt.Errorf("cwt: cannot fetch COSE Key Set: %w", err)
	}

	verifyErr := errors.New("no usable COSE key has the token's kid")
	for _, k := range keys {
		if !bytes.Equal(k.kid, kid) || (v.cfg.Algorithm != "" && k.name != v.cfg.Algorithm) {
			continue
		}
		// Verify also refuses a token whose protected alg isn't the key's.
		if err := msg.Verify(nil, k.verifier); err != nil {
			verifyErr = fmt.Errorf("signature does not verify: %w", err)
			continue
		}
		verifyErr = nil
		break
	}
	if verifyErr != nil {
		return nil, fmt.Errorf("cwt: cannot verify the token: %w", verifyErr)
	}

	claims, err := decodeCWTClaims(msg.Payload)
	if err != nil {
		return nil, fmt.Errorf("cwt: decode claims: %w", err)
	}

	if err := v.validateStandardClaims(claims); err != nil {
		return nil, err
	}
	return claims, nil
}

// VerifyCWTSubjectToken verifies the base64url-encoded CWT and returns the
// verified claims as both a jwt.Token (for direct use) and an unsigned-JWT
// string (for the claims-mode ERS).
func (v *CWTVerifier) VerifyCWTSubjectToken(ctx context.Context, subjectToken string) (jwt.Token, string, error) {
	claims, err := v.VerifyCWTClaims(ctx, subjectToken)
	if err != nil {
		return nil, "", err
	}

	tok, err := claimsToJWTToken(claims)
	if err != nil {
		return nil, "", fmt.Errorf("cwt: build jwt.Token: %w", err)
	}
	unsigned, err := encodeUnsignedJWT(claims)
	if err != nil {
		return nil, "", fmt.Errorf("cwt: encode unsigned JWT: %w", err)
	}
	return tok, unsigned, nil
}

// validateStandardClaims enforces iss / aud / exp / nbf per RFC 8392 §3.
// exp is required: a token without one would never stop being accepted.
func (v *CWTVerifier) validateStandardClaims(c map[string]any) error {
	if iss, _ := c["iss"].(string); iss != v.cfg.Issuer {
		return fmt.Errorf("cwt: iss mismatch (got %q, want %q)", iss, v.cfg.Issuer)
	}
	if !audienceContains(c["aud"], v.cfg.Audience) {
		return fmt.Errorf("cwt: aud does not contain %q", v.cfg.Audience)
	}
	now := float64(time.Now().Unix())
	exp, ok := numericDate(c["exp"])
	if !ok {
		return errors.New("cwt: token has no numeric exp")
	}
	if now >= exp {
		return errors.New("cwt: token expired")
	}
	if raw, present := c["nbf"]; present {
		nbf, numeric := numericDate(raw)
		if !numeric {
			return errors.New("cwt: nbf is not numeric")
		}
		if now < nbf {
			return errors.New("cwt: token not yet valid")
		}
	}
	return nil
}

// keys returns the cached COSE Key Set, refreshing it from cose_keys_url if it
// is stale or empty. The fetch is shared by the callers waiting for it, so one
// that gives up doesn't abort it.
func (v *CWTVerifier) keys(ctx context.Context) ([]coseVerificationKey, error) {
	if set, ok := v.cachedKeys(); ok {
		return set, nil
	}
	done := v.fetch.DoChan("", func() (any, error) {
		return v.refreshKeysRecovering(context.WithoutCancel(ctx))
	})
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case res := <-done:
		set, _ := res.Val.([]coseVerificationKey)
		return set, res.Err
	}
}

// refreshKeysRecovering is refreshKeys with a panic turned into a failed fetch:
// it runs on its own goroutine, where a panic would end the process. The panic
// is logged here, once; the callers get an error that doesn't repeat it.
func (v *CWTVerifier) refreshKeysRecovering(ctx context.Context) (_ []coseVerificationKey, err error) {
	defer func() {
		if r := recover(); r != nil {
			err = errors.New("the key set fetch panicked")
			v.mu.Lock()
			v.failedAt, v.fetchErr = time.Now(), err
			v.mu.Unlock()
			if v.log != nil {
				// Not ctx: it names one caller, and the fetch is every caller's.
				v.log.ErrorContext(context.Background(), "panic while fetching the COSE key set",
					slog.String("panic", boundedText(fmt.Sprint(r), maxLoggedTextLen)),
					slog.String("stack", boundedText(string(debug.Stack()), maxLoggedStackLen)),
				)
			}
		}
	}()
	return v.refreshKeys(ctx)
}

// cachedKeys returns the cached set while it is fresh.
func (v *CWTVerifier) cachedKeys() ([]coseVerificationKey, bool) {
	v.mu.RLock()
	defer v.mu.RUnlock()
	fresh := len(v.cachedSet) > 0 && time.Since(v.cachedAt) < v.cfg.CacheTTL
	return v.cachedSet, fresh
}

// refreshKeys fetches the key set and caches it. For keySetFetchBackoff after
// a failure it returns that failure instead, so tokens can't make the verifier
// hammer an IdP that is down. Only v.fetch calls it.
func (v *CWTVerifier) refreshKeys(ctx context.Context) ([]coseVerificationKey, error) {
	// A fetch may have finished since the caller looked.
	if set, ok := v.cachedKeys(); ok {
		return set, nil
	}
	v.mu.RLock()
	failedAt, fetchErr := v.failedAt, v.fetchErr
	v.mu.RUnlock()
	if fetchErr != nil && time.Since(failedAt) < keySetFetchBackoff {
		return nil, fetchErr
	}

	set, skipped, err := v.fetchKeySet(ctx)
	v.mu.Lock()
	if err != nil {
		v.failedAt, v.fetchErr = time.Now(), err
	} else {
		v.cachedSet, v.cachedAt = set, time.Now()
		v.failedAt, v.fetchErr = time.Time{}, nil
	}
	v.mu.Unlock()
	if err != nil {
		return nil, err
	}

	if v.log != nil {
		names := make([]string, 0, len(set))
		for _, k := range set {
			names = append(names, fmt.Sprintf("%s kid %x", k.name, k.kid[:min(len(k.kid), loggedKidLen)]))
		}
		v.log.InfoContext(ctx, "COSE key set refreshed",
			slog.String("url", v.cfg.COSEKeysURL),
			slog.Any("keys", names),
		)
		if len(skipped) > 0 {
			v.log.WarnContext(ctx, "COSE key set entries skipped",
				slog.String("url", v.cfg.COSEKeysURL),
				slog.Any("entries", skipped),
			)
		}
	}
	return set, nil
}

// fetchKeySet reads and decodes the key set, within keySetFetchTimeout and
// maxKeySetLen. It also returns why each skipped entry was.
func (v *CWTVerifier) fetchKeySet(ctx context.Context) ([]coseVerificationKey, []string, error) {
	ctx, cancel := context.WithTimeout(ctx, keySetFetchTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, v.cfg.COSEKeysURL, nil) //nolint:gosec // G704: the URL is operator configuration
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("Accept", "application/cose-key-set+cbor")
	resp, err := v.cfg.HTTPClient.Do(req) //nolint:gosec // G704: as above
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("cose key set fetch returned %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxKeySetLen+1))
	if err != nil {
		return nil, nil, err
	}
	if len(body) > maxKeySetLen {
		return nil, nil, fmt.Errorf("cose key set is larger than %d bytes", maxKeySetLen)
	}
	return decodeCOSEKeySet(body)
}

// --- CWT claims decoding -----------------------------------------------------

// decodeCWTClaims parses a CBOR claims map (RFC 8392 §3) into a string-keyed
// Go map suitable for downstream JWT serialization. Standard integer-label
// claims are renamed to their JWT equivalents, and win over a text claim that
// has the same name.
func decodeCWTClaims(payload []byte) (map[string]any, error) {
	var generic map[any]any
	if err := cbor.Unmarshal(payload, &generic); err != nil {
		return nil, err
	}
	out := make(map[string]any, len(generic))
	texts := make(map[string]any)
	for k, v := range generic {
		switch key := k.(type) {
		case int64:
			name, ok := cwtIntLabelToName(key)
			if !ok {
				out["cwt:"+strconv.FormatInt(key, 10)] = normalizeCBOR(v)
				continue
			}
			out[name] = claimValue(name, v)
		case uint64:
			name, ok := cwtIntLabelToName(int64(key))
			if !ok {
				out["cwt:"+strconv.FormatUint(key, 10)] = normalizeCBOR(v)
				continue
			}
			out[name] = claimValue(name, v)
		case string:
			texts[key] = v
		default:
			// Unknown key type — skip.
		}
	}
	for name, v := range texts {
		if _, registered := out[name]; !registered {
			out[name] = normalizeCBOR(v)
		}
	}
	// `cti` (label 7) is bytes; surface as base64url so it survives JSON.
	if cti, ok := out["cti"].([]byte); ok {
		out["cti"] = base64.RawURLEncoding.EncodeToString(cti)
	}
	// `jti` is the JWT equivalent of cti; populate both for compatibility.
	if _, hasCti := out["cti"]; hasCti {
		if _, hasJti := out["jti"]; !hasJti {
			out["jti"] = out["cti"]
		}
	}
	return out, nil
}

// DecodeCWTClaimsFromToken decodes the claims of a base64url-encoded CWT
// WITHOUT verifying its signature. It exists for consumers that receive a
// token already verified upstream by the auth interceptor (the ERS on the
// with_request_token path receives the raw CWT, not the unsigned-JWT bridge).
// Never use it as an authentication step.
func DecodeCWTClaimsFromToken(tokenRaw string) (map[string]any, error) {
	msg, err := decodeSign1FromToken(tokenRaw)
	if err != nil {
		return nil, err
	}
	if len(msg.Payload) == 0 {
		return nil, errors.New("cwt: empty payload")
	}
	return decodeCWTClaims(msg.Payload)
}

// DecodeClaimsFromToken decodes the claims of a bearer token in either wire
// format the platform accepts — a JOSE JWT (including the alg=none bridge
// from encodeUnsignedJWT) or a base64url COSE_Sign1 CWT — WITHOUT verifying
// its signature. JOSE is tried first; on failure the token is decoded as a
// CWT, whose integer-label claims are renamed to their JWT names (iss, sub,
// aud, exp, ...) so callers read one map shape regardless of format.
//
// It exists for entity resolution providers that receive the raw bearer
// already verified upstream by the auth interceptor (the KAS rewrap path
// hands the ERS entity.Token{Jwt: bearer} verbatim, and that bearer is a
// CWT since the CWT migration). Never use it as an authentication step.
func DecodeClaimsFromToken(ctx context.Context, tokenRaw string) (map[string]any, error) {
	parsed, joseErr := jwt.ParseString(tokenRaw, jwt.WithVerify(false), jwt.WithValidate(false))
	if joseErr == nil {
		m, err := parsed.AsMap(ctx)
		if err != nil {
			return nil, fmt.Errorf("read jwt claims: %w", err)
		}
		return m, nil
	}
	m, cwtErr := DecodeCWTClaimsFromToken(tokenRaw)
	if cwtErr != nil {
		return nil, fmt.Errorf("token is neither JWT nor CWT: %w", errors.Join(joseErr, cwtErr))
	}
	return m, nil
}

// cwtIntLabelToName maps CWT integer claim labels (RFC 8392 §4) to JWT
// claim names so downstream code can read them with familiar keys.
func cwtIntLabelToName(label int64) (string, bool) {
	switch label {
	case cwtLabelIss:
		return "iss", true
	case cwtLabelSub:
		return "sub", true
	case cwtLabelAud:
		return "aud", true
	case cwtLabelExp:
		return "exp", true
	case cwtLabelNbf:
		return "nbf", true
	case cwtLabelIat:
		return "iat", true
	case cwtLabelCti:
		return "cti", true
	case cwtLabelCnf:
		return "cnf", true
	default:
		return "", false
	}
}

// normalizeCBOR converts the CBOR generic types (map[any]any, []any with
// int64 / uint64 / []byte / string elements) into Go-idiomatic types
// (map[string]any, []any) so json.Marshal produces sensible output.
func normalizeCBOR(v any) any {
	switch x := v.(type) {
	case map[any]any:
		m := make(map[string]any, len(x))
		for k, vv := range x {
			switch key := k.(type) {
			case string:
				m[key] = normalizeCBOR(vv)
			case int64:
				m[strconv.FormatInt(key, 10)] = normalizeCBOR(vv)
			case uint64:
				m[strconv.FormatUint(key, 10)] = normalizeCBOR(vv)
			}
		}
		return m
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalizeCBOR(e)
		}
		return out
	case uint64:
		return int64(x)
	default:
		return v
	}
}

// StructpbSafe recursively converts v into a shape structpb.NewStruct can
// accept, dropping any element it cannot represent. It exists because the CWT
// decode path above hands back native Go types that structpb.NewStruct
// rejects outright — time.Time for CBOR tag-0/tag-1 timestamps, cbor.Tag for
// any tag the decoder does not recognize, and []byte for byte strings — so a
// legitimately signed, trusted-issuer CWT carrying e.g. a last_charge_at
// timestamp must not fail a whole CreateEntityChainsFromTokens call with a
// 500. Entity resolution providers apply it to the raw claim map they carry
// through verbatim, never to values rebuilt from a typed struct, so a field
// the spec has not yet named is still carried through for audit.
func StructpbSafe(v any) (any, bool) {
	switch x := v.(type) {
	case map[string]any:
		out := make(map[string]any, len(x))
		for k, vv := range x {
			if sv, ok := StructpbSafe(vv); ok {
				out[k] = sv
			}
		}
		return out, true
	case []any:
		out := make([]any, 0, len(x))
		for _, vv := range x {
			if sv, ok := StructpbSafe(vv); ok {
				out = append(out, sv)
			}
		}
		return out, true
	case time.Time:
		return x.Unix(), true
	case []byte:
		return base64.RawURLEncoding.EncodeToString(x), true
	case uint64:
		return int64(x), true
	case nil, bool, string,
		int, int8, int16, int32, int64,
		uint, uint8, uint16, uint32,
		float32, float64:
		return v, true
	default:
		return nil, false
	}
}

// --- unsigned JWT bridge -----------------------------------------------------

// encodeUnsignedJWT serializes the claims map as an alg=none JWT
// (`base64url(header).base64url(claims).`). The claims-mode ERS parses with
// `jwt.WithVerify(false)`, so an unsigned representation is the cheapest
// safe bridge from a verified CWT to the existing JWT-shaped pipeline.
func encodeUnsignedJWT(claims map[string]any) (string, error) {
	header := `{"alg":"none","typ":"JWT"}`
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString([]byte(header)) +
		"." + base64.RawURLEncoding.EncodeToString(body) +
		".", nil
}

// claimsToJWTToken hydrates a jwt.Token from the JSON-shaped claims map.
func claimsToJWTToken(claims map[string]any) (jwt.Token, error) {
	body, err := json.Marshal(claims)
	if err != nil {
		return nil, err
	}
	tok, err := jwt.Parse(body, jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, err
	}
	return tok, nil
}

// --- COSE Key Set decoding ---------------------------------------------------

// coseVerificationKey is one usable entry of the key set. The key decides the
// algorithm its tokens are checked under.
type coseVerificationKey struct {
	kid      []byte
	name     string // the algorithm's COSE name
	verifier cose.Verifier
}

// mldsa87Verifier is a cose.Verifier for ML-DSA-87: the pure form with an
// empty context (RFC 9964).
type mldsa87Verifier struct {
	key *mldsa.PublicKey
}

func (mldsa87Verifier) Algorithm() cose.Algorithm { return coseAlgorithmMLDSA87 }

func (m mldsa87Verifier) Verify(content, signature []byte) error {
	if err := mldsa.Verify(m.key, content, signature, nil); err != nil {
		return cose.ErrVerification
	}
	return nil
}

// decodeCOSEKeySet parses a COSE Key Set per RFC 9052 §7 — a CBOR array of
// COSE_Keys. EC2 P-256 (ES256) and AKP ML-DSA-87 keys are returned; any other
// or malformed entry is skipped, and the second result says why.
func decodeCOSEKeySet(payload []byte) ([]coseVerificationKey, []string, error) {
	var raw []cbor.RawMessage
	if err := cbor.Unmarshal(payload, &raw); err != nil {
		return nil, nil, fmt.Errorf("cbor decode COSE Key Set: %w", err)
	}
	out := make([]coseVerificationKey, 0, len(raw))
	var skipped []string
	more := 0
	for i, entry := range raw {
		key, err := parseCOSEKey(entry)
		if err != nil {
			if len(skipped) < maxSkippedReported {
				skipped = append(skipped, fmt.Sprintf("entry %d: %v", i, err))
			} else {
				more++
			}
			continue
		}
		out = append(out, key)
	}
	if more > 0 {
		skipped = append(skipped, fmt.Sprintf("%d more", more))
	}
	if len(out) == 0 {
		return nil, nil, fmt.Errorf("COSE Key Set contains no usable ES256 or ML-DSA-87 keys %q", skipped)
	}
	return out, skipped, nil
}

// parseCOSEKey reads one entry of the key set.
func parseCOSEKey(entry []byte) (coseVerificationKey, error) {
	var m map[int64]any
	if err := cbor.Unmarshal(entry, &m); err != nil || m == nil {
		return coseVerificationKey{}, errors.New("not a map with integer labels")
	}
	switch kty, _ := coseInt(m[coseKeyLabelKty]); kty {
	case coseKtyEC2:
		return parseCOSEEC2Key(m)
	case coseKtyAKP:
		return parseCOSEAKPKey(m)
	default:
		return coseVerificationKey{}, errors.New("kty is neither EC2 nor AKP")
	}
}

// parseCOSEEC2Key reads an EC2 P-256 public key. Its alg may be absent.
func parseCOSEEC2Key(m map[int64]any) (coseVerificationKey, error) {
	if _, private := m[coseKeyLabelD]; private {
		return coseVerificationKey{}, errors.New("EC2 key carries private key material")
	}
	kid, _ := m[coseKeyLabelKid].([]byte)
	if len(kid) == 0 {
		return coseVerificationKey{}, errors.New("EC2 key has no kid")
	}
	if v, present := m[coseKeyLabelAlg]; present {
		if alg, ok := coseInt(v); !ok || alg != int64(cose.AlgorithmES256) {
			return coseVerificationKey{}, errors.New("EC2 key's alg is not ES256")
		}
	}
	if crv, _ := coseInt(m[coseKeyLabelCrv]); crv != coseCrvP256 {
		return coseVerificationKey{}, errors.New("EC2 key's crv is not P-256")
	}
	x, _ := m[coseKeyLabelX].([]byte)
	y, _ := m[coseKeyLabelY].([]byte)
	if len(x) != p256CoordinateLen || len(y) != p256CoordinateLen {
		return coseVerificationKey{}, fmt.Errorf("EC2 key has a coordinate that is not %d bytes", p256CoordinateLen)
	}
	point := append(append([]byte{sec1Uncompressed}, x...), y...)
	public, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return coseVerificationKey{}, errors.New("EC2 key's point is not on the curve")
	}
	verifier, err := cose.NewVerifier(cose.AlgorithmES256, public)
	if err != nil {
		return coseVerificationKey{}, fmt.Errorf("EC2 key: %w", err)
	}
	return coseVerificationKey{kid: kid, name: algorithmES256, verifier: verifier}, nil
}

// parseCOSEAKPKey reads an ML-DSA-87 key: exactly kty, kid, alg and pub, so
// an entry carrying a private key is never used.
func parseCOSEAKPKey(m map[int64]any) (coseVerificationKey, error) {
	const members = 4
	if alg, _ := coseInt(m[coseKeyLabelAlg]); alg != int64(coseAlgorithmMLDSA87) {
		return coseVerificationKey{}, errors.New("AKP key's alg is not ML-DSA-87")
	}
	kid, _ := m[coseKeyLabelKid].([]byte)
	if len(kid) != mldsaKidLen {
		return coseVerificationKey{}, fmt.Errorf("AKP key's kid is not %d bytes", mldsaKidLen)
	}
	if len(m) != members {
		return coseVerificationKey{}, errors.New("AKP key has members besides kty, kid, alg and pub")
	}
	pub, _ := m[coseKeyLabelPub].([]byte)
	// Refuses any length but ML-DSA-87's 2,592 bytes.
	key, err := mldsa.NewPublicKey(mldsa.MLDSA87(), pub)
	if err != nil {
		return coseVerificationKey{}, fmt.Errorf("AKP key's pub: %w", err)
	}
	return coseVerificationKey{kid: kid, name: algorithmMLDSA87, verifier: mldsa87Verifier{key: key}}, nil
}

// --- small helpers -----------------------------------------------------------

// numericDate reads a decoded NumericDate claim (RFC 8392 §2): seconds since
// 1970, possibly fractional. A negative one is refused: normalizeCBOR wraps an
// integer past int64 to a negative.
func numericDate(v any) (float64, bool) {
	var f float64
	switch x := v.(type) {
	case int64:
		f = float64(x)
	case float64:
		f = x
	default:
		return 0, false
	}
	return f, f >= 0 && !math.IsInf(f, 1)
}

func audienceContains(claim any, want string) bool {
	switch x := claim.(type) {
	case string:
		return x == want
	case []any:
		for _, e := range x {
			if s, ok := e.(string); ok && s == want {
				return true
			}
		}
	case []string:
		for _, s := range x {
			if s == want {
				return true
			}
		}
	}
	return false
}
