package purchasestatus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/opentdf/platform/service/internal/servicetoken"
)

const (
	tokenPath        = "/oauth/token" //nolint:gosec // G101 false positive: an endpoint path, not a credential
	defaultTimeout   = 3 * time.Second
	defaultCacheTTL  = 5 * time.Second
	maxBodyBytes     = 16 << 10
	sweepThreshold   = 4096
	bearerAuthPrefix = "Bearer "
)

// ErrNoPurchase is identity's 404: no unexpired, unrefunded purchase, or an
// unknown or deleted buyer or creator.
var ErrNoPurchase = errors.New("no purchase")

// Client asks identity whether a buyer holds access to a creator. Only a yes
// is cached, for CacheTTL and never past its expires_at.
type Client struct {
	cfg      Config
	http     *http.Client
	minter   *servicetoken.Minter
	now      func() time.Time
	cacheTTL time.Duration

	mu    sync.Mutex
	cache map[string]time.Time // buyer + "/" + creator -> until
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
		cache:    make(map[string]time.Time),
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
// earlier of identity's expires_at and now plus CacheTTL, so a grant built on
// it lapses as soon as the answer would be asked again. Every other outcome,
// ErrNoPurchase included, is an error and grants nothing.
func (c *Client) Lookup(ctx context.Context, buyer, creator string) (time.Time, error) {
	if buyer == "" || creator == "" {
		return time.Time{}, ErrNoPurchase
	}
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}
	key := buyer + "/" + creator
	if until, ok := c.cached(key); ok {
		return until, nil
	}
	expires, err := c.fetch(ctx, buyer, creator)
	if err != nil {
		return time.Time{}, err
	}
	now := c.now()
	if !expires.After(now) {
		return time.Time{}, ErrNoPurchase
	}
	until := now.Add(c.cacheTTL)
	if expires.Before(until) {
		until = expires
	}
	c.store(key, until, now)
	return until, nil
}

func (c *Client) cached(key string) (time.Time, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	until, ok := c.cache[key]
	if !ok {
		return time.Time{}, false
	}
	if !c.now().Before(until) {
		delete(c.cache, key)
		return time.Time{}, false
	}
	return until, true
}

func (c *Client) store(key string, until, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cache) >= sweepThreshold {
		for k, u := range c.cache {
			if !now.Before(u) {
				delete(c.cache, k)
			}
		}
	}
	c.cache[key] = until
}

type httpStatusError struct{ code int }

func (e *httpStatusError) Error() string { return fmt.Sprintf("identity returned HTTP %d", e.code) }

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
		var ue *url.Error
		if !errors.Is(err, servicetoken.ErrCredentialsRejected) && errors.As(err, &ue) {
			err = fmt.Errorf("service token: %w", ue.Err)
		}
		return time.Time{}, err
	}
	endpoint := strings.TrimRight(c.cfg.URL, "/") + "/accounts/" + url.PathEscape(buyer) + "/purchases/" + url.PathEscape(creator)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Authorization", bearerAuthPrefix+string(token))
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err // the URL carries both account ids
		}
		return time.Time{}, fmt.Errorf("purchase lookup: %w", err)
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
	dec := json.NewDecoder(io.LimitReader(resp.Body, maxBodyBytes))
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
