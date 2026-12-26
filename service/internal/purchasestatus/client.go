package purchasestatus

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opentdf/platform/service/internal/servicetoken"
)

const (
	tokenPath       = "/oauth/token" //nolint:gosec // G101 false positive: an endpoint path, not a credential
	defaultTimeout  = 3 * time.Second
	defaultCacheTTL = 5 * time.Second
	maxBodyBytes    = 16 << 10
	sweepThreshold  = 4096
	// maxErrorBytes bounds a logged error's text whatever it holds: the
	// configured host name is part of a failed connection's.
	maxErrorBytes = 200
	// maxCacheEntries bounds the cache. A no is cached for any creator the
	// request names, so without a bound a caller naming many creators could
	// grow it for cache_ttl. When full of live answers, new answers are not
	// remembered: the next lookup asks identity again.
	maxCacheEntries = 16384
	// identity reads a service CWT only from this header; it answers one in
	// Authorization with 401.
	serviceTokenHeader = "X-Auth-Token" //nolint:gosec // G101 false positive: a header name, not a credential
)

// ErrNoPurchase is identity's 404: no unexpired, unrefunded purchase, or an
// unknown or deleted buyer or creator.
var ErrNoPurchase = errors.New("no purchase")

// Client asks identity whether a buyer holds access to a creator. Both
// answers are cached for CacheTTL: a yes never past its expires_at, and a no
// so a non-buyer's reads do not each call identity, at the cost of a new
// purchase taking up to CacheTTL to apply. Failures are never cached.
type Client struct {
	cfg      Config
	http     *http.Client
	minter   *servicetoken.Minter
	now      func() time.Time
	cacheTTL time.Duration

	mu    sync.Mutex
	cache map[string]cached // buyer + "/" + creator
	asked uint64            // numbers the lookups in the order they started
}

// grantMargin is how long a yes outlives its last reuse. The resolver judges
// a grant's expiry to the whole second, a moment after the lookup, so an
// answer handed out just before its own end would grant nothing.
const grantMargin = 2 * time.Second

// cached is one remembered answer, given again before reuse: a no, or a yes
// that grants until until.
type cached struct {
	reuse time.Time
	until time.Time
	no    bool
	asked uint64 // the lookup it came from
}

// New validates cfg. The service CWT is minted on first use.
func New(cfg Config) (*Client, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	cacheTTL := cfg.CacheTTL
	if cacheTTL <= 0 {
		cacheTTL = defaultCacheTTL
	}
	// A 3xx must not turn into an answer from somewhere else.
	refuse := func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	hc := &http.Client{Timeout: timeout, CheckRedirect: refuse}
	return &Client{
		cfg:  cfg,
		http: hc,
		minter: servicetoken.New(servicetoken.Config{
			TokenURL:     strings.TrimRight(cfg.URL, "/") + tokenPath,
			ClientID:     cfg.ClientID,
			ClientSecret: cfg.ClientSecret,
		}, hc),
		now:      time.Now,
		cacheTTL: cacheTTL,
		cache:    make(map[string]cached),
	}, nil
}

// Format renders only the endpoint and client id, never the secret or token.
func (c *Client) Format(f fmt.State, _ rune) {
	_, _ = fmt.Fprintf(f, "purchasestatus.Client{url: %s, client_id: %s}", c.cfg.URL, c.cfg.ClientID)
}

// LogValue keeps slog from reflecting over the secret-bearing fields.
func (c *Client) LogValue() slog.Value {
	return slog.GroupValue(slog.String("url", c.cfg.URL), slog.String("client_id", c.cfg.ClientID))
}

// Lookup returns until when buyer may read creator's sold content: the
// earlier of identity's expires_at and CacheTTL plus grantMargin from when
// identity answered, so a grant built on it lapses soon after the answer would
// be asked again. Every other outcome,
// ErrNoPurchase included, is an error and grants nothing.
func (c *Client) Lookup(ctx context.Context, buyer, creator string) (time.Time, error) {
	if buyer == "" || creator == "" {
		return time.Time{}, ErrNoPurchase
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	key := buyer + "/" + creator
	if hit, ok := c.cached(key); ok {
		if hit.no {
			return time.Time{}, ErrNoPurchase
		}
		return hit.until, nil
	}
	c.mu.Lock()
	c.asked++
	asked := c.asked
	c.mu.Unlock()
	expires, err := c.fetch(ctx, buyer, creator)
	now := c.now()
	if errors.Is(err, ErrNoPurchase) || (err == nil && !expires.After(now)) {
		c.store(key, cached{reuse: now.Add(c.cacheTTL), no: true, asked: asked}, now)
		return time.Time{}, ErrNoPurchase
	}
	if err != nil {
		return time.Time{}, &boundedError{err}
	}
	until := now.Add(c.cacheTTL + grantMargin)
	if expires.Before(until) {
		until = expires
	}
	c.store(key, cached{reuse: until.Add(-grantMargin), until: until, asked: asked}, now)
	return until, nil
}

func (c *Client) cached(key string) (cached, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	hit, ok := c.cache[key]
	// A lapsed answer stays for store to compare with, until the sweep.
	if !ok || !c.now().Before(hit.reuse) {
		return cached{}, false
	}
	return hit, true
}

// store keeps answer, unless a lookup that started later has already answered.
func (c *Client) store(key string, answer cached, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= sweepThreshold {
		for k, a := range c.cache {
			if !now.Before(a.reuse) {
				delete(c.cache, k)
			}
		}
	}
	prev, ok := c.cache[key]
	if (ok && prev.asked > answer.asked) || (!ok && len(c.cache) >= maxCacheEntries) {
		return
	}
	c.cache[key] = answer
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return fmt.Sprintf("identity returned HTTP %d", e.code) }

// transportError says why a request got no usable answer, for the log. Go's
// own error can hold the URL, which names both accounts, and quotes a
// malformed answer at any length, so only the text of a failed connection is
// kept.
func transportError(err error) error {
	var ne net.Error
	var op *net.OpError
	var ce *tls.CertificateVerificationError
	switch {
	case errors.Is(err, context.Canceled):
		return context.Canceled
	case errors.As(err, &ne) && ne.Timeout():
		return errors.New("no answer in time")
	case errors.As(err, &ce):
		return errors.New("certificate does not verify")
	case errors.As(err, &op):
		return op
	case errors.Is(err, io.ErrUnexpectedEOF):
		return errors.New("answer cut short")
	}
	return errors.New("no usable HTTP answer")
}

// tokenError is a failed mint's cause, for the log: identity's status or
// refusal, whose texts are fixed, or else a fixed reason, since any other
// error can quote the answer.
func tokenError(err error) error {
	var se *servicetoken.StatusError
	if errors.As(err, &se) || errors.Is(err, servicetoken.ErrCredentialsRejected) || errors.Is(err, servicetoken.ErrNoToken) {
		return err
	}
	var syntax *json.SyntaxError
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &syntax) || errors.As(err, &mismatch) {
		return errors.New("service token: body does not decode")
	}
	return fmt.Errorf("service token: %w", transportError(err))
}

// boundedError is err with its text cut to maxErrorBytes.
type boundedError struct{ err error }

func (e *boundedError) Unwrap() error { return e.err }

func (e *boundedError) Error() string {
	text := e.err.Error()
	if len(text) > maxErrorBytes {
		text = strings.ToValidUTF8(text[:maxErrorBytes], "")
	}
	return text
}

func (c *Client) fetch(ctx context.Context, buyer, creator string) (time.Time, error) {
	t, err := c.fetchOnce(ctx, buyer, creator, false)
	var hse *httpStatusError
	if errors.As(err, &hse) && hse.code == http.StatusUnauthorized {
		// The cached service CWT was refused: mint a fresh one, once.
		return c.fetchOnce(ctx, buyer, creator, true)
	}
	return t, err
}

func (c *Client) fetchOnce(ctx context.Context, buyer, creator string, fresh bool) (time.Time, error) {
	token, err := c.minter.Token(ctx, fresh)
	if err != nil {
		return time.Time{}, tokenError(err)
	}
	endpoint := strings.TrimRight(c.cfg.URL, "/") + "/accounts/" + url.PathEscape(buyer) + "/purchases/" + url.PathEscape(creator)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set(serviceTokenHeader, string(token))
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return time.Time{}, fmt.Errorf("purchase lookup: %w", transportError(err))
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return time.Time{}, ErrNoPurchase
	default:
		return time.Time{}, &httpStatusError{code: resp.StatusCode}
	}
	var a struct {
		ExpiresAt *int64 `json:"expires_at"`
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return time.Time{}, fmt.Errorf("purchase lookup: %w", transportError(err))
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(&a); err != nil {
		return time.Time{}, errors.New("purchase lookup: body does not decode")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return time.Time{}, errors.New("purchase lookup: trailing data after the answer")
	}
	if a.ExpiresAt == nil {
		return time.Time{}, errors.New("purchase lookup: no expires_at")
	}
	return time.Unix(*a.ExpiresAt, 0), nil
}
