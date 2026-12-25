package purchasestatus

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	buyer   = "11111111-1111-4111-8111-111111111111"
	creator = "22222222-2222-4222-8222-222222222222"
	id      = "opentdf-platform"
	secret  = "s3cret-value"
)

// fakeIdentity serves the token endpoint and the purchase lookup as identity
// does (authnz-rs docs/creator-access-purchase.md): it reads the service CWT
// only from X-Auth-Token, 401 without one, and answers 400 for an id that is
// not a UUID.
type fakeIdentity struct {
	mu      sync.Mutex
	status  int
	body    string
	lookups int
	mints   int
	reject  int // answer this many lookups 401 first
	gotPath string
	gotAuth string
}

func (f *fakeIdentity) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if r.URL.Path == "/oauth/token" {
		u, p, ok := r.BasicAuth()
		if !ok || u != id || p != secret {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		f.mints++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fmt.Sprintf("tok-%d", f.mints), "expires_in": 3600})
		return
	}
	f.lookups++
	f.gotPath = r.URL.Path
	f.gotAuth = r.Header.Get("X-Auth-Token")
	if f.gotAuth == "" {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte("Missing token"))
		return
	}
	var ids [2]string
	if parts := strings.Split(r.URL.Path, "/"); len(parts) == 5 {
		ids = [2]string{parts[2], parts[4]}
	}
	for _, v := range ids {
		if _, err := uuid.Parse(v); err != nil || strings.Contains(v, ":") {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	if f.reject > 0 {
		f.reject--
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	w.WriteHeader(f.status)
	_, _ = w.Write([]byte(f.body))
}

func newClient(t *testing.T, f *fakeIdentity, now *time.Time) *Client {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: id, ClientSecret: secret})
	require.NoError(t, err)
	c.now = func() time.Time { return *now }
	return c
}

func TestLookup_YesIsCachedNeverPastExpiry(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusOK, body: fmt.Sprintf(`{"expires_at":%d}`, now.Unix()+3)}
	c := newClient(t, f, &now)

	until, err := c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, now.Add(3*time.Second), until, "expires_at before now+cache_ttl wins")
	assert.Equal(t, "/accounts/"+buyer+"/purchases/"+creator, f.gotPath)
	assert.Equal(t, "tok-1", f.gotAuth)

	_, err = c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, 1, f.lookups, "cached")

	now = now.Add(3 * time.Second)
	f.body = fmt.Sprintf(`{"expires_at":%d}`, now.Unix()+3600)
	until, err = c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, 2, f.lookups, "asked again at expires_at")
	assert.Equal(t, now.Add(7*time.Second), until, "a long purchase grants for cache_ttl plus the margin")

	// Reused to the last moment of cache_ttl, the answer still has time to run.
	now = now.Add(4999 * time.Millisecond)
	until, err = c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, 2, f.lookups, "cached")
	assert.Greater(t, until.Sub(now), grantMargin)
	now = now.Add(time.Millisecond)
	_, err = c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, 3, f.lookups, "asked again after cache_ttl")
}

// A no is remembered for cache_ttl, so a non-buyer's reads don't each call
// identity; a purchase made meanwhile applies once it lapses, at most
// cache_ttl later.
func TestLookup_NoIsCachedForCacheTTL(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusNotFound}
	c := newClient(t, f, &now)
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.ErrorIs(t, err, ErrNoPurchase)
	}
	assert.Equal(t, 1, f.lookups, "the second no comes from the cache")

	// The buyer pays; the cached no still answers until cache_ttl (5 s) lapses.
	f.status, f.body = http.StatusOK, fmt.Sprintf(`{"expires_at":%d}`, now.Unix()+3600)
	now = now.Add(4999 * time.Millisecond)
	_, err := c.Lookup(t.Context(), buyer, creator)
	require.ErrorIs(t, err, ErrNoPurchase)
	assert.Equal(t, 1, f.lookups)

	now = now.Add(time.Millisecond)
	_, err = c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err, "the purchase applies at cache_ttl")
	assert.Equal(t, 2, f.lookups)
}

func TestLookup_CacheIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusNotFound}
	c := newClient(t, f, &now)
	for i := range maxCacheEntries {
		c.store(fmt.Sprintf("b/%d", i), cached{reuse: now.Add(time.Minute), no: true}, now)
	}
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.ErrorIs(t, err, ErrNoPurchase)
	}
	assert.Equal(t, 2, f.lookups, "a full cache remembers nothing new")
	assert.Len(t, c.cache, maxCacheEntries)

	// Once the live answers lapse, the sweep makes room again.
	now = now.Add(time.Minute)
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.ErrorIs(t, err, ErrNoPurchase)
	}
	assert.Equal(t, 3, f.lookups)
	assert.Len(t, c.cache, 1)
}

func TestLookup_FailsClosed(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	for name, tc := range map[string]struct {
		status int
		body   string
	}{
		"server error":    {http.StatusInternalServerError, ""},
		"forbidden":       {http.StatusForbidden, ""},
		"redirect":        {http.StatusFound, ""},
		"not json":        {http.StatusOK, "yes"},
		"no expires_at":   {http.StatusOK, `{}`},
		"null expires_at": {http.StatusOK, `{"expires_at":null}`},
		"string":          {http.StatusOK, `{"expires_at":"1800000100"}`},
		"trailing data":   {http.StatusOK, `{"expires_at":1800000100}{}`},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeIdentity{status: tc.status, body: tc.body}
			c := newClient(t, f, &now)
			_, err := c.Lookup(t.Context(), buyer, creator)
			require.Error(t, err)
			_, err = c.Lookup(t.Context(), buyer, creator)
			require.Error(t, err)
			assert.Equal(t, 2, f.lookups, "nothing cached")
		})
	}
}

// An expires_at already past is identity's no: remembered like a 404.
func TestLookup_AlreadyExpiredIsANo(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusOK, body: `{"expires_at":1800000000}`}
	c := newClient(t, f, &now)
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.ErrorIs(t, err, ErrNoPurchase)
	}
	assert.Equal(t, 1, f.lookups)
}

func TestLookup_StaleTokenRetriedOnce(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusOK, body: `{"expires_at":1800000100}`, reject: 1}
	c := newClient(t, f, &now)
	_, err := c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	assert.Equal(t, 2, f.mints)
	assert.Equal(t, "tok-2", f.gotAuth)

	f.reject = 2
	c2 := newClient(t, f, &now)
	_, err = c2.Lookup(t.Context(), "33333333-3333-4333-8333-333333333333", creator)
	require.Error(t, err, "a second 401 is not retried")
}

func TestLookup_CancelledContext(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	f := &fakeIdentity{status: http.StatusOK, body: `{"expires_at":1800000100}`}
	c := newClient(t, f, &now)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, err := c.Lookup(ctx, buyer, creator)
	require.Error(t, err)
	assert.Zero(t, f.lookups)
}

func TestClient_FormatHidesSecret(t *testing.T) {
	now := time.Now()
	c := newClient(t, &fakeIdentity{}, &now)
	for _, verb := range []string{"%v", "%+v", "%#v", "%s"} {
		assert.NotContains(t, fmt.Sprintf(verb, c), secret)
	}
	assert.NotContains(t, Config{URL: "https://x.example", ClientID: id, ClientSecret: secret}.LogValue().String(), secret)
}

func TestConfig_Validate(t *testing.T) {
	ok := Config{URL: "https://identity.example.com", ClientID: id, ClientSecret: secret}
	require.NoError(t, ok.Validate())
	require.NoError(t, Config{URL: "http://127.0.0.1:8080", ClientID: id, ClientSecret: secret}.Validate())
	for name, mutate := range map[string]func(*Config){
		"no url":            func(c *Config) { c.URL = "" },
		"plain http":        func(c *Config) { c.URL = "http://identity.example.com" },
		"userinfo":          func(c *Config) { c.URL = "https://u:p@identity.example.com" },
		"query":             func(c *Config) { c.URL = "https://identity.example.com/?x=1" },
		"no client id":      func(c *Config) { c.ClientID = "" },
		"no secret":         func(c *Config) { c.ClientSecret = "" },
		"timeout over 5s":   func(c *Config) { c.Timeout = 6 * time.Second },
		"cache ttl over 5s": func(c *Config) { c.CacheTTL = 6 * time.Second },
	} {
		t.Run(name, func(t *testing.T) {
			c := ok
			mutate(&c)
			require.Error(t, c.Validate())
		})
	}
}

// A lookup that started earlier but answers later never replaces the newer
// answer, even one that has lapsed.
func TestLookup_SlowOlderAnswerIsNotKept(t *testing.T) {
	for name, wait := range map[string]time.Duration{"live": 0, "lapsed": defaultCacheTTL} {
		t.Run(name, func(t *testing.T) {
			now := time.Unix(1_800_000_000, 0)
			var lookups atomic.Int32
			arrived, release := make(chan struct{}), make(chan struct{})
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/oauth/token" {
					_, _ = w.Write([]byte(`{"access_token":"tok","expires_in":3600}`))
					return
				}
				if lookups.Add(1) == 1 {
					close(arrived)
					<-release
					_, _ = fmt.Fprintf(w, `{"expires_at":%d}`, now.Unix()+3600)
					return
				}
				w.WriteHeader(http.StatusNotFound) // refunded meanwhile
			}))
			t.Cleanup(srv.Close)
			c, err := New(Config{URL: srv.URL, ClientID: id, ClientSecret: secret})
			require.NoError(t, err)
			var offset atomic.Int64
			c.now = func() time.Time { return now.Add(time.Duration(offset.Load())) }

			done := make(chan error, 1)
			go func() {
				_, err := c.Lookup(t.Context(), buyer, creator)
				done <- err
			}()
			<-arrived
			_, err = c.Lookup(t.Context(), buyer, creator)
			require.ErrorIs(t, err, ErrNoPurchase)
			offset.Store(int64(wait))
			_, _ = c.cached(buyer + "/" + creator)
			close(release)
			require.NoError(t, <-done)

			_, err = c.Lookup(t.Context(), buyer, creator)
			require.ErrorIs(t, err, ErrNoPurchase, "the older yes is not remembered")
		})
	}
}
