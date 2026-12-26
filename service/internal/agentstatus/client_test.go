package agentstatus

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	fakeClientID     = "opentdf"
	fakeClientSecret = "s3cret-client-value"
	fakeTokenPrefix  = "svc-cwt-"
	testIncident     = "inc-9"
)

// fakeIdentity stands in for authnz-rs: POST /oauth/token (client_credentials,
// HTTP Basic) and GET /agents/{did}/status behind X-Auth-Token. Both bodies
// are written from explicit JSON maps in authnz-rs's shape (oidc.rs
// TokenResponse, agent_state.rs AgentStatus), so these tests do not lean on
// Status's own JSON tags.
type fakeIdentity struct {
	mu          sync.Mutex
	status      map[string]any
	rawStatus   string // when set, sent as the 200 status body verbatim
	statusCode  int    // when set, the status endpoint answers only this code
	successCode int    // when set, the status body is sent with this code
	tokenCode   int    // when set, the token endpoint answers only this code
	tokenBody   map[string]any
	reject401   int
	redirectTo  string
	tokenCalls  int
	statusCalls int
	paths       []string
	issued      map[string]bool // every CWT minted; like authnz-rs, any of them is accepted
}

func (f *fakeIdentity) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/oauth/token":
		f.serveToken(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.EscapedPath(), "/agents/") &&
		strings.HasSuffix(r.URL.EscapedPath(), "/status"):
		f.serveStatus(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (f *fakeIdentity) serveToken(w http.ResponseWriter, r *http.Request) {
	id, secret, ok := r.BasicAuth()
	if !ok || id != fakeClientID || secret != fakeClientSecret || r.FormValue("grant_type") != "client_credentials" {
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	f.tokenCalls++
	if f.tokenCode != 0 {
		w.WriteHeader(f.tokenCode)
		return
	}
	token := fmt.Sprintf("%s%d", fakeTokenPrefix, f.tokenCalls)
	if f.issued == nil {
		f.issued = make(map[string]bool)
	}
	f.issued[token] = true
	body := map[string]any{
		"access_token": token,
		"token_type":   "Bearer",
		"expires_in":   3600,
		"id_token":     "eyJ.id.token",
		"scope":        "openid",
	}
	for k, v := range f.tokenBody {
		body[k] = v
	}
	w.Header().Set("Cache-Control", "no-store")
	_ = json.NewEncoder(w).Encode(body)
}

func (f *fakeIdentity) serveStatus(w http.ResponseWriter, r *http.Request) {
	f.statusCalls++
	f.paths = append(f.paths, r.URL.EscapedPath())
	if f.redirectTo != "" {
		http.Redirect(w, r, f.redirectTo, http.StatusFound)
		return
	}
	if f.reject401 > 0 || !f.issued[r.Header.Get("X-Auth-Token")] {
		if f.reject401 > 0 {
			f.reject401--
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	if f.statusCode != 0 {
		w.WriteHeader(f.statusCode)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if f.successCode != 0 {
		w.WriteHeader(f.successCode)
	}
	if f.rawStatus != "" {
		_, _ = w.Write([]byte(f.rawStatus))
		return
	}
	_ = json.NewEncoder(w).Encode(f.status)
}

func (f *fakeIdentity) set(st map[string]any) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.status = st
}

func (f *fakeIdentity) calls() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.statusCalls
}

func (f *fakeIdentity) tokens() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.tokenCalls
}

func (f *fakeIdentity) requested() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

// clock is the test's time source; Check may read it from other goroutines.
type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) get() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newTestClient(t *testing.T, f http.Handler) (*Client, *clock, *httptest.Server) {
	t.Helper()
	srv := httptest.NewServer(f)
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: fakeClientID, ClientSecret: fakeClientSecret})
	require.NoError(t, err)
	clk := &clock{now: time.Unix(1_790_000_000, 0)}
	c.now = clk.get
	c.minter.WithClock(clk.get)
	return c, clk, srv
}

// wireStatus is a contract v2 status body for the test agent, as authnz-rs's
// AgentStatus serializes it.
func wireStatus(validUntil time.Time, mutate ...func(map[string]any)) map[string]any {
	st := map[string]any{
		"agent":           testDID,
		"owner":           "owner-1",
		"swarm":           testSwarm,
		"state":           "eligible",
		"state_version":   testVersion,
		"appraised_until": validUntil.Unix() + 600,
		"appraised_by":    "guardian",
		"incident":        nil,
		"valid_until":     validUntil.Unix(),
	}
	for _, m := range mutate {
		m(st)
	}
	return st
}

func withVersion(v int) func(map[string]any) {
	return func(st map[string]any) { st["state_version"] = v }
}

func quarantined(v int) func(map[string]any) {
	return func(st map[string]any) {
		st["state"] = "quarantined"
		st["incident"] = testIncident
		st["state_version"] = v
	}
}

// tokenAt is the test subject holding a token minted at state_version v.
func tokenAt(v uint64) Subject {
	s := subject()
	s.StateVersion = v
	return s
}

func denial(t *testing.T, err error) *DenialError {
	t.Helper()
	var d *DenialError
	require.ErrorAs(t, err, &d)
	return d
}

func denialReason(t *testing.T, err error) string {
	t.Helper()
	return denial(t, err).Reason
}

var _ Checker = (*Client)(nil)

func TestNew(t *testing.T) {
	t.Run("disabled config yields no client", func(t *testing.T) {
		c, err := New(Config{})
		require.Error(t, err)
		assert.Nil(t, c)
	})
	t.Run("enabled config is validated", func(t *testing.T) {
		c, err := New(Config{URL: "http://identity.arkavo.net", ClientID: fakeClientID, ClientSecret: fakeClientSecret})
		require.Error(t, err)
		assert.Nil(t, c)
	})
	t.Run("valid config", func(t *testing.T) {
		c, err := New(Config{URL: "https://identity.arkavo.net", ClientID: fakeClientID, ClientSecret: fakeClientSecret})
		require.NoError(t, err)
		assert.NotNil(t, c)
	})
}

func TestCheck_EligibleAgentPasses(t *testing.T) {
	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	f.set(wireStatus(clk.get().Add(5 * time.Second)))

	require.NoError(t, c.Check(t.Context(), subject()), "an eligible check must return a true nil")
	assert.Equal(t, []string{"/agents/" + testDID + "/status"}, f.requested())
	assert.Equal(t, 1, f.tokens())
}

func TestCheck_DeniesQuarantineAndMismatches(t *testing.T) {
	for name, tt := range map[string]struct {
		mutate func(map[string]any)
		reason string
	}{
		"quarantined":    {quarantined(4), ReasonNotEligible},
		"suspended":      {func(s map[string]any) { s["state"] = "suspended" }, ReasonNotEligible},
		"agent mismatch": {func(s map[string]any) { s["agent"] = "did:key:z6Mkrotated" }, ReasonAgentMismatch},
		"swarm mismatch": {func(s map[string]any) { s["swarm"] = "kit-other" }, ReasonSwarmMismatch},
		"owner mismatch": {func(s map[string]any) { s["owner"] = "owner-2" }, ReasonOwnerMismatch},
		// Contract v2: recovery leaves the identity unassessed (state_version+1)
		// until a Guardian appraises it.
		"recovered, not yet re-appraised": {func(s map[string]any) { s["state"] = "unassessed"; s["state_version"] = testVersion + 1 }, ReasonNotEligible},
		// Re-appraised after recovery: the token from before the quarantine stays dead.
		"re-appraised after recovery": {withVersion(testVersion + 2), ReasonTokenVersionStale},
		// Contract v2: swarm is "" while the agent has no swarm.
		"agent has no swarm":   {func(s map[string]any) { s["swarm"] = "" }, ReasonSwarmMismatch},
		"state_version absent": {func(s map[string]any) { delete(s, "state_version") }, ReasonStatusMissingVersion},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeIdentity{}
			c, clk, _ := newTestClient(t, f)
			f.set(wireStatus(clk.get().Add(5*time.Second), tt.mutate))
			assert.Equal(t, tt.reason, denialReason(t, c.Check(t.Context(), subject())))
		})
	}
}

func TestCheck_QuarantineCarriesIncident(t *testing.T) {
	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	f.set(wireStatus(clk.get().Add(5*time.Second), quarantined(4)))
	d := denial(t, c.Check(t.Context(), subject()))
	assert.Equal(t, ReasonNotEligible, d.Reason)
	assert.Equal(t, testIncident, d.Incident)
	assert.Equal(t, uint64(4), d.StateVersion)
	assert.Equal(t, "quarantined", d.State)
	assert.Equal(t, testDID, d.Agent)
}

func TestCheck_UnreachableDenies(t *testing.T) {
	t.Run("server down", func(t *testing.T) {
		f := &fakeIdentity{}
		c, _, srv := newTestClient(t, f)
		srv.Close()
		assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
	})
	for _, code := range []int{http.StatusInternalServerError, http.StatusNoContent, http.StatusBadRequest} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			f := &fakeIdentity{statusCode: code}
			c, _, _ := newTestClient(t, f)
			assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
		})
	}
	// Only 200 carries a status; any other code denies even with a valid body.
	for _, code := range []int{http.StatusCreated, http.StatusAccepted, http.StatusNonAuthoritativeInfo, http.StatusPartialContent} {
		t.Run(http.StatusText(code)+" with a valid body", func(t *testing.T) {
			f := &fakeIdentity{successCode: code}
			c, clk, _ := newTestClient(t, f)
			f.set(wireStatus(clk.get().Add(5 * time.Second)))
			assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
		})
	}
	t.Run("context canceled", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		ctx, cancel := context.WithCancel(t.Context())
		cancel()
		assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(ctx, subject())))
	})
}

// Every body that does not decode as a status denies.
func TestCheck_UndecodableStatusDenies(t *testing.T) {
	for name, tt := range map[string]struct {
		body   func(validUntil int64) string
		reason string
	}{
		"not JSON":               {func(int64) string { return "<html>ok</html>" }, ReasonUnreachable},
		"negative state_version": {func(v int64) string { return statusJSON(`"state_version":-1`, v) }, ReasonUnreachable},
		"state_version a string": {func(v int64) string { return statusJSON(`"state_version":"7"`, v) }, ReasonUnreachable},
		"truncated":              {func(int64) string { return `{"agent":"` + testDID + `"` }, ReasonUnreachable},
		// The object only closes past the body limit, so the read is cut short.
		"larger than the body limit": {func(v int64) string {
			return `{"pad":"` + strings.Repeat("x", maxBodyBytes) + `",` + statusJSON(`"state_version":3`, v)[1:]
		}, ReasonUnreachable},
		// null decodes to a zero Status, which binds to nothing.
		"null": {func(int64) string { return "null" }, ReasonAgentMismatch},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeIdentity{}
			c, clk, _ := newTestClient(t, f)
			f.rawStatus = tt.body(clk.get().Add(5 * time.Second).Unix())
			assert.Equal(t, tt.reason, denialReason(t, c.Check(t.Context(), subject())))
		})
	}
}

func statusJSON(stateVersion string, validUntil int64) string {
	return fmt.Sprintf(`{"agent":%q,"owner":"owner-1","swarm":%q,"state":"eligible",%s,"appraised_until":null,"appraised_by":"owner","incident":null,"valid_until":%d}`,
		testDID, testSwarm, stateVersion, validUntil)
}

// The largest body that fits the limit is still accepted.
func TestCheck_BodyWithinLimitAccepted(t *testing.T) {
	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	body := statusJSON(`"state_version":3`, clk.get().Add(5*time.Second).Unix())
	f.rawStatus = body + strings.Repeat(" ", maxBodyBytes-len(body))
	require.NoError(t, c.Check(t.Context(), subject()))
}

func TestCheck_StateVersionHighWater(t *testing.T) {
	t.Run("regression denied and not cached", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(5)))
		require.NoError(t, c.Check(t.Context(), tokenAt(5)))

		clk.advance(6 * time.Second)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(4)))
		assert.Equal(t, ReasonStateVersionRegressed, denialReason(t, c.Check(t.Context(), tokenAt(4))))
		assert.Equal(t, ReasonStateVersionRegressed, denialReason(t, c.Check(t.Context(), tokenAt(4))))
		assert.Equal(t, 3, f.calls(), "a regressed status must never be cached")

		// The mark stayed at 5: version 5 is accepted again, 4 never was.
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(5)))
		require.NoError(t, c.Check(t.Context(), tokenAt(5)))
	})
	t.Run("a denied status still raises the mark", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), quarantined(6)))
		assert.Equal(t, ReasonNotEligible, denialReason(t, c.Check(t.Context(), tokenAt(5))))
		assert.Equal(t, ReasonNotEligible, denialReason(t, c.Check(t.Context(), tokenAt(5))))
		assert.Equal(t, 2, f.calls(), "a denied status must never be cached")

		// A replay of the pre-quarantine eligible status is refused.
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(5)))
		assert.Equal(t, ReasonStateVersionRegressed, denialReason(t, c.Check(t.Context(), tokenAt(5))))
		assert.Equal(t, 3, f.calls())

		// Recovered (7, unassessed) and re-appraised (8): only a token minted
		// after the re-appraisal is released.
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(8)))
		assert.Equal(t, ReasonTokenVersionStale, denialReason(t, c.Check(t.Context(), tokenAt(5))))
		require.NoError(t, c.Check(t.Context(), tokenAt(8)))
	})
	t.Run("a status for another agent does not move the mark", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(99), func(s map[string]any) {
			s["agent"] = "did:key:z6Mkother"
		}))
		assert.Equal(t, ReasonAgentMismatch, denialReason(t, c.Check(t.Context(), subject())))
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
	})
	// A concurrent fetch that saw the quarantine raises the mark past the
	// cached version; the entry is dropped, so the next request asks
	// identity and logs the quarantine and its incident rather than a
	// regression.
	t.Run("a mark raised past the cached version drops the entry", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(5)))
		require.NoError(t, c.Check(t.Context(), tokenAt(5)))

		f.set(wireStatus(clk.get().Add(5*time.Second), quarantined(6)))
		st, err := c.fetch(t.Context(), testDID)
		require.NoError(t, err)
		require.NotNil(t, c.record(st, tokenAt(5)))

		d := denial(t, c.Check(t.Context(), tokenAt(5)))
		assert.Equal(t, ReasonNotEligible, d.Reason)
		assert.Equal(t, testIncident, d.Incident)
		assert.Equal(t, uint64(6), d.StateVersion)
	})
	t.Run("a cache hit is judged against the current mark", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(5)))
		require.NoError(t, c.Check(t.Context(), tokenAt(5)))
		// Stands in for a concurrent fetch that saw a later version while
		// version 5 was still cached.
		c.mu.Lock()
		c.highWater[testDID] = 6
		c.mu.Unlock()
		assert.Equal(t, ReasonStateVersionRegressed, denialReason(t, c.Check(t.Context(), tokenAt(5))))
		assert.Equal(t, 1, f.calls())
	})
}

// A renewal keeps state_version, so tokens minted before it keep working;
// a token newer than the cached status skips the cache, and one newer than
// the live status is refused (identity never serves an older version than a
// token it minted). Any mismatch between the token's version and the
// status's withholds.
func TestCheck_TokenStateVersion(t *testing.T) {
	t.Run("renewal keeps earlier tokens", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		clk.advance(6 * time.Second)
		f.set(wireStatus(clk.get().Add(5*time.Second), func(s map[string]any) {
			s["appraised_until"] = clk.get().Add(15 * time.Minute).Unix()
		}))
		require.NoError(t, c.Check(t.Context(), subject()))
	})
	t.Run("a newer token skips the cached status", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(testVersion+2)))
		require.NoError(t, c.Check(t.Context(), tokenAt(testVersion+2)))
		assert.Equal(t, 2, f.calls())
		assert.Equal(t, ReasonTokenVersionStale, denialReason(t, c.Check(t.Context(), subject())),
			"the older token is judged against the newer cached status")
		assert.Equal(t, 2, f.calls())
	})
	t.Run("a live status behind the token is refused", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		assert.Equal(t, ReasonStatusBehindToken, denialReason(t, c.Check(t.Context(), tokenAt(testVersion+1))))
	})
	// Contract v2 bumps state_version on a swarm change, so a token minted in
	// swarm A never matches again once the agent has moved to B, even after
	// it moves back to A.
	t.Run("a swarm change and back withholds the first token", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))

		clk.advance(6 * time.Second)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(testVersion+1), func(s map[string]any) {
			s["swarm"] = "kit-other"
		}))
		assert.Equal(t, ReasonTokenVersionStale, denialReason(t, c.Check(t.Context(), subject())))

		clk.advance(6 * time.Second)
		f.set(wireStatus(clk.get().Add(5*time.Second), withVersion(testVersion+2)))
		assert.Equal(t, ReasonTokenVersionStale, denialReason(t, c.Check(t.Context(), subject())),
			"back in the first swarm, the first token still does not match")
		require.NoError(t, c.Check(t.Context(), tokenAt(testVersion+2)))
	})
}

func TestCheck_CacheHonoursValidUntil(t *testing.T) {
	t.Run("cached until valid_until", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(2 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 1, f.calls())
		clk.advance(3 * time.Second)
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 2, f.calls())
	})
	t.Run("never longer than 5 s", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(time.Minute)))
		require.NoError(t, c.Check(t.Context(), subject()))
		clk.advance(4 * time.Second)
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 1, f.calls())
		clk.advance(2 * time.Second)
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 2, f.calls())
	})
	// A live answer decides the request it was fetched for, even when this
	// host's clock is past valid_until; it is just not reused.
	for name, validUntil := range map[string]func(now time.Time) map[string]any{
		"valid_until already past (clock skew)": func(now time.Time) map[string]any { return wireStatus(now.Add(-time.Second)) },
		"valid_until equal to now":              func(now time.Time) map[string]any { return wireStatus(now) },
		"valid_until missing": func(now time.Time) map[string]any {
			st := wireStatus(now)
			delete(st, "valid_until")
			return st
		},
	} {
		t.Run(name+": used once, not cached", func(t *testing.T) {
			f := &fakeIdentity{}
			c, clk, _ := newTestClient(t, f)
			f.set(validUntil(clk.get()))
			require.NoError(t, c.Check(t.Context(), subject()))
			require.NoError(t, c.Check(t.Context(), subject()))
			assert.Equal(t, 2, f.calls())
		})
	}
	t.Run("quarantine lands within one lease", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		f.set(wireStatus(clk.get().Add(10*time.Second), quarantined(4)))
		clk.advance(5 * time.Second)
		assert.Equal(t, ReasonNotEligible, denialReason(t, c.Check(t.Context(), subject())))
	})
	t.Run("a cached status is judged against each subject", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		// The cache is keyed by DID: another agent asks for its own status.
		other := subject()
		other.DID = "did:key:z6Mkother"
		assert.Equal(t, ReasonAgentMismatch, denialReason(t, c.Check(t.Context(), other)))
		assert.Equal(t, 2, f.calls())
	})
}

func TestCheck_ServiceToken(t *testing.T) {
	t.Run("reused until shortly before it expires", func(t *testing.T) {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		clk.advance(6 * time.Second)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 1, f.tokens())

		clk.advance(time.Hour - time.Minute)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 2, f.tokens())
	})
	t.Run("retried once with a fresh token after a 401", func(t *testing.T) {
		f := &fakeIdentity{reject401: 1}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		require.NoError(t, c.Check(t.Context(), subject()))
		assert.Equal(t, 2, f.tokens())
		assert.Equal(t, 2, f.calls())
	})
	t.Run("a second 401 denies without another retry", func(t *testing.T) {
		f := &fakeIdentity{reject401: 5}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
		assert.Equal(t, 2, f.tokens())
		assert.Equal(t, 2, f.calls())
	})
	// The token endpoint's own 404 says nothing about the agent.
	for _, code := range []int{http.StatusNotFound, http.StatusInternalServerError} {
		t.Run(fmt.Sprintf("token endpoint %d denies as unreachable", code), func(t *testing.T) {
			f := &fakeIdentity{tokenCode: code}
			c, _, _ := newTestClient(t, f)
			assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
			assert.Equal(t, 1, f.tokens(), "a token failure is not retried")
			assert.Equal(t, 0, f.calls())
		})
	}
	// A 401 or 403 from the token endpoint is identity refusing this
	// platform's credentials: an operator must fix them, so it gets its own
	// reason rather than reading as a transient outage.
	for _, code := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		t.Run(fmt.Sprintf("token endpoint %d denies as rejected credentials", code), func(t *testing.T) {
			f := &fakeIdentity{tokenCode: code}
			c, _, _ := newTestClient(t, f)
			assert.Equal(t, ReasonStatusCredentialsRejected, denialReason(t, c.Check(t.Context(), subject())))
			assert.Equal(t, 1, f.tokens(), "a token failure is not retried")
			assert.Equal(t, 0, f.calls())
		})
	}
	t.Run("wrong client secret denies as rejected credentials", func(t *testing.T) {
		f := &fakeIdentity{}
		srv := httptest.NewServer(f)
		t.Cleanup(srv.Close)
		c, err := New(Config{URL: srv.URL, ClientID: fakeClientID, ClientSecret: "wrong"})
		require.NoError(t, err)
		assert.Equal(t, ReasonStatusCredentialsRejected, denialReason(t, c.Check(t.Context(), subject())))
		assert.Equal(t, 0, f.calls())
	})
	for name, body := range map[string]map[string]any{
		"empty access_token":  {"access_token": ""},
		"access_token absent": {"access_token": nil},
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeIdentity{tokenBody: body}
			c, _, _ := newTestClient(t, f)
			assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
			assert.Equal(t, 0, f.calls())
		})
	}
	for name, expiresIn := range map[string]any{
		"expires_in absent":   nil,
		"expires_in a week":   7 * 24 * 3600,
		"expires_in huge":     int64(1) << 62,
		"expires_in negative": -1,
		// Times a second, this wraps past math.MinInt64 to about +292 years.
		"expires_in negative, overflowing": int64(-9_223_372_037),
	} {
		t.Run(name, func(t *testing.T) {
			f := &fakeIdentity{tokenBody: map[string]any{"expires_in": expiresIn}}
			c, clk, _ := newTestClient(t, f)
			f.set(wireStatus(clk.get().Add(5 * time.Second)))
			require.NoError(t, c.Check(t.Context(), subject()))
			clk.advance(48 * time.Hour)
			f.set(wireStatus(clk.get().Add(5 * time.Second)))
			require.NoError(t, c.Check(t.Context(), subject()))
			assert.Equal(t, 2, f.tokens(), "a token is never trusted past the one-hour cap")
		})
	}
}

// A redirect is a non-200 answer: it denies, and the service CWT is never
// forwarded to wherever it points.
func TestCheck_RedirectNotFollowed(t *testing.T) {
	var elsewhere sync.Mutex
	var seen []string
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		elsewhere.Lock()
		defer elsewhere.Unlock()
		seen = append(seen, r.Header.Get("X-Auth-Token"))
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(target.Close)
	f := &fakeIdentity{redirectTo: target.URL + "/collect"}
	c, _, _ := newTestClient(t, f)
	assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
	elsewhere.Lock()
	defer elsewhere.Unlock()
	assert.Empty(t, seen)
}

func TestCheck_RefusesUnscopedTokensWithoutCalling(t *testing.T) {
	f := &fakeIdentity{}
	c, _, _ := newTestClient(t, f)
	for _, tt := range []struct {
		s      Subject
		reason string
	}{
		{Subject{Swarm: testSwarm, Owner: "owner-1", StateVersion: testVersion}, ReasonMissingSubject},
		{Subject{DID: testDID, Swarm: testSwarm, Owner: "owner-1"}, ReasonMissingStateVersion},
		{Subject{DID: testDID, Owner: "owner-1", StateVersion: testVersion}, ReasonMissingSwarm},
		{Subject{DID: testDID, Swarm: testSwarm, StateVersion: testVersion}, ReasonMissingOwner},
		{Subject{DID: "..", Swarm: testSwarm, Owner: "owner-1", StateVersion: testVersion}, ReasonMalformedDID},
		{Subject{DID: "did:key:z6Mk/b", Swarm: testSwarm, Owner: "owner-1", StateVersion: testVersion}, ReasonMalformedDID},
		{Subject{DID: "did:key:z6Mk%2f", Swarm: testSwarm, Owner: "owner-1", StateVersion: testVersion}, ReasonMalformedDID},
		{Subject{DID: "wl-00112233445566778899aabbccddeeff", Swarm: testSwarm, Owner: "owner-1", StateVersion: testVersion}, ReasonMalformedDID},
	} {
		assert.Equal(t, tt.reason, denialReason(t, c.Check(t.Context(), tt.s)), "%+v", tt.s)
	}
	assert.Equal(t, 0, f.calls())
	assert.Equal(t, 0, f.tokens())
}

// The fetch path refuses a malformed sub on its own too, so no future caller
// can put an unchecked value into the status URL.
func TestStatusRefusesMalformedDID(t *testing.T) {
	f := &fakeIdentity{}
	c, _, _ := newTestClient(t, f)
	_, err := c.fetchOnce(t.Context(), "../../oauth/token", false)
	require.Error(t, err)
	assert.Equal(t, 0, f.calls())
	assert.Equal(t, 0, f.tokens())
}

// Contract v2 errors: 404 unknown agent and 403 (this platform's client
// is not in AGENT_STATUS_CLIENT_IDS) both deny, each with its own reason so
// the log names the misconfiguration.
func TestCheck_NotFoundAndForbiddenDeny(t *testing.T) {
	for code, reason := range map[int]string{
		http.StatusNotFound:  ReasonUnknownAgent,
		http.StatusForbidden: ReasonStatusForbidden,
	} {
		t.Run(http.StatusText(code), func(t *testing.T) {
			f := &fakeIdentity{statusCode: code}
			c, _, _ := newTestClient(t, f)
			assert.Equal(t, reason, denialReason(t, c.Check(t.Context(), subject())))
		})
	}
}

func TestCheck_Concurrent(t *testing.T) {
	other := "did:key:z6Mkother"
	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	f.set(wireStatus(clk.get().Add(5 * time.Second)))

	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := range 64 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := subject()
			if i%2 == 1 {
				s.DID = other
			}
			if i%8 == 0 {
				clk.advance(time.Second)
			}
			errs <- c.Check(t.Context(), s)
		}()
	}
	wg.Wait()
	close(errs)
	var allowed, agentMismatch int
	for err := range errs {
		if err == nil {
			allowed++
			continue
		}
		// The fake answers with testDID's status for every DID.
		require.Equal(t, ReasonAgentMismatch, denialReason(t, err))
		agentMismatch++
	}
	assert.Equal(t, 32, allowed)
	assert.Equal(t, 32, agentMismatch)
}

// Neither the client secret nor the service CWT reaches an error, a log line
// or a formatted Client.
func TestSecretsNeverRendered(t *testing.T) {
	var errs []error
	for _, f := range []*fakeIdentity{
		{tokenCode: http.StatusUnauthorized},
		{reject401: 5},
		{statusCode: http.StatusInternalServerError},
		{rawStatus: "not json"},
		{tokenBody: map[string]any{"expires_in": "soon"}},
	} {
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5 * time.Second)))
		err := c.Check(t.Context(), subject())
		require.Error(t, err)
		errs = append(errs, err)
	}

	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	f.set(wireStatus(clk.get().Add(5 * time.Second)))
	require.NoError(t, c.Check(t.Context(), subject()))
	held, err := c.minter.Token(t.Context(), false)
	require.NoError(t, err)
	require.Equal(t, fakeTokenPrefix+"1", string(held), "the client holds a token to leak")

	var rendered []string
	for _, err := range errs {
		for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%q"} {
			rendered = append(rendered, fmt.Sprintf(verb, err))
		}
	}
	for _, verb := range []string{"%v", "%+v", "%#v", "%s", "%d", "%q", "%x"} {
		rendered = append(rendered, fmt.Sprintf(verb, c))
	}
	var buf bytes.Buffer
	for _, h := range []slog.Handler{slog.NewTextHandler(&buf, nil), slog.NewJSONHandler(&buf, nil)} {
		slog.New(h).Info(
			"checker",
			slog.Any("client", c),
			slog.Any("err", errs[0]),
		)
	}
	rendered = append(rendered, buf.String())
	for _, r := range rendered {
		assert.NotContains(t, r, fakeClientSecret)
		assert.NotContains(t, r, fakeTokenPrefix)
	}
}

// hangingIdentity mints service tokens and never answers a status request
// until the caller gives up.
func hangingIdentity() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost && r.URL.Path == "/oauth/token" {
			_ = json.NewEncoder(w).Encode(map[string]any{"access_token": fakeTokenPrefix + "1", "expires_in": 3600})
			return
		}
		<-r.Context().Done()
	})
}

// Check bounds itself at 2 x timeout whatever the caller's context allows,
// so a KAS rewrap is never held longer than that by identity.
func TestCheck_OverallDeadline(t *testing.T) {
	srv := httptest.NewServer(hangingIdentity())
	t.Cleanup(srv.Close)
	const timeout = 50 * time.Millisecond
	c, err := New(Config{URL: srv.URL, ClientID: fakeClientID, ClientSecret: fakeClientSecret, Timeout: timeout})
	require.NoError(t, err)
	// Defeat the per-call bound so only Check's own deadline can end the wait.
	c.http.Timeout = time.Minute

	start := time.Now()
	assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(t.Context(), subject())))
	elapsed := time.Since(start)
	assert.GreaterOrEqual(t, elapsed, 2*timeout-10*time.Millisecond)
	assert.Less(t, elapsed, time.Second)
}

// The overall deadline is derived from the caller's context: a caller that
// gives up sooner stops the check sooner.
func TestCheck_CallerDeadlineWins(t *testing.T) {
	srv := httptest.NewServer(hangingIdentity())
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: fakeClientID, ClientSecret: fakeClientSecret, Timeout: 5 * time.Second})
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()

	start := time.Now()
	assert.Equal(t, ReasonUnreachable, denialReason(t, c.Check(ctx, subject())))
	assert.Less(t, time.Since(start), time.Second)
}

// slog resolves a LogValuer before any handler formats it, so a logged
// Client renders as its endpoint and client id only.
func TestClientLogValue(t *testing.T) {
	c, _, srv := newTestClient(t, &fakeIdentity{})
	var buf bytes.Buffer
	slog.New(slog.NewJSONHandler(&buf, nil)).Info("m", slog.Any("client", c))
	var rec map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &rec))
	assert.Equal(t, map[string]any{"url": srv.URL, "client_id": fakeClientID}, rec["client"])
}

// raw answers with bytes net/http would not send.
func raw(answer string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		conn, _, err := http.NewResponseController(w).Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(conn, answer)
		_ = conn.Close()
	}
}

// The cause is logged and identity can answer anything: none of it, and no
// URL, reaches it, from either request.
func TestCheck_CauseQuotesNothing(t *testing.T) {
	long := "private" + strings.Repeat("A", 2800)
	for name, answer := range map[string]string{
		"trailer":     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\n{\"\r\n0\r\n" + long + "\r\n\r\n",
		"header":      "HTTP/1.1 200 OK\r\n" + long + "\r\n\r\n",
		"status line": "HTTP/1.1 " + long + "\r\n\r\n",
		"number":      "HTTP/1.1 200 OK\r\n\r\n{\"state_version\":1." + strings.Repeat("7", 2800) + "}",
		"closed":      "",
	} {
		for _, route := range []string{"token", "status"} {
			t.Run(route+" "+name, func(t *testing.T) {
				f := &fakeIdentity{}
				c, _, _ := newTestClient(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					if (r.URL.Path == tokenPath) == (route == "token") {
						raw(strings.ReplaceAll(answer, "state_version", map[string]string{"token": "expires_in", "status": "state_version"}[route]))(w, r)
						return
					}
					f.ServeHTTP(w, r)
				}))
				cause := denial(t, c.Check(t.Context(), subject())).Cause
				require.Error(t, cause)
				for _, private := range []string{"private", "AAAA", "7777", "://"} {
					assert.NotContains(t, cause.Error(), private)
				}
				assert.LessOrEqual(t, len(cause.Error()), 200)
			})
		}
	}
}

// What identity says of an agent is logged: it stays on its line and short,
// and still denies.
func TestCheck_StatusTextIsBounded(t *testing.T) {
	long := "x\nlevel=INFO " + strings.Repeat("A", 2800)
	f := &fakeIdentity{}
	c, clk, _ := newTestClient(t, f)
	f.set(wireStatus(clk.get().Add(5*time.Second), func(st map[string]any) {
		st["state"], st["incident"] = long, long
	}))
	d := denial(t, c.Check(t.Context(), subject()))
	assert.Equal(t, ReasonNotEligible, d.Reason)
	for _, text := range []string{d.State, d.Incident} {
		assert.True(t, strings.HasPrefix(text, "x?level=INFO AAAA"), text)
		assert.LessOrEqual(t, len(text), 200)
	}
}

// unreachableAnswer lets the token request through and fails the next one's
// connection, to a host with a long name.
type unreachableAnswer struct{}

func (unreachableAnswer) RoundTrip(r *http.Request) (*http.Response, error) {
	if r.Method == http.MethodPost {
		return http.DefaultTransport.RoundTrip(r)
	}
	host := strings.Repeat("h", 2800)
	return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: host}}
}

// The answer's own failure is as short as the token's.
func TestCheck_FailedAnswerTextIsBounded(t *testing.T) {
	c, _, _ := newTestClient(t, &fakeIdentity{})
	c.http.Transport = unreachableAnswer{}
	d := denial(t, c.Check(t.Context(), subject()))
	require.Error(t, d.Cause)
	text := d.Cause.Error()
	assert.Contains(t, text, "dial tcp: lookup hhhh")
	assert.True(t, strings.HasSuffix(text, "no such host"), text)
	assert.LessOrEqual(t, len(text), 200)
}

// The state decides as identity sent it, not as it is logged.
func TestCheck_OnlyTheExactStateIsEligible(t *testing.T) {
	for _, state := range []string{"eligible\n", "eligible\u200b", "\u200beligible"} {
		f := &fakeIdentity{}
		c, clk, _ := newTestClient(t, f)
		f.set(wireStatus(clk.get().Add(5*time.Second), func(st map[string]any) { st["state"] = state }))
		assert.Equal(t, ReasonNotEligible, denialReason(t, c.Check(t.Context(), subject())), "%q", state)
	}
}
