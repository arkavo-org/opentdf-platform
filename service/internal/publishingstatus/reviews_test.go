package publishingstatus

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func reviewsBody(body string) func(http.ResponseWriter, *http.Request, int) {
	return func(w http.ResponseWriter, _ *http.Request, _ int) { _, _ = w.Write([]byte(body)) }
}

func TestOpenReviews(t *testing.T) {
	e := newEnv(t, nil)
	e.arks.handler = reviewsBody(`{"attributes":[{"fqn":"https://arkavo.net/attr/purchase/value/ABC","reportId":"r-1"}]}`)
	for range 2 {
		open, until, err := e.client.OpenReviews(t.Context())
		require.NoError(t, err)
		assert.Equal(t, map[string]string{"https://arkavo.net/attr/purchase/value/abc": "r-1"}, open)
		assert.False(t, until.IsZero())
	}
	assert.Equal(t, 1, e.arks.count(), "the answer is reused")
	assert.Equal(t, []string{"/moderation/v1/review-access"}, e.arks.paths)
}

func TestOpenReviews_NoneOpenIsAnAnswer(t *testing.T) {
	e := newEnv(t, nil)
	e.arks.handler = reviewsBody(`{"attributes":[]}`)
	open, _, err := e.client.OpenReviews(t.Context())
	require.NoError(t, err)
	assert.Empty(t, open)
}

func TestOpenReviews_RetriesOnceWithAFreshToken(t *testing.T) {
	e := newEnv(t, nil)
	e.arks.handler = func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"attributes":[]}`))
	}
	_, _, err := e.client.OpenReviews(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, e.identity.minted())
}

func TestOpenReviews_UnclearAnswersAreErrorsAndNotCached(t *testing.T) {
	entry := `{"fqn":"https://a.net/attr/b/value/c","reportId":"r"},`
	for name, body := range map[string]string{
		"no list":      `{}`,
		"null list":    `{"attributes":null}`,
		"no report id": `{"attributes":[{"fqn":"https://a.net/attr/b/value/c"}]}`,
		"no fqn":       `{"attributes":[{"reportId":"r"}]}`,
		"trailing":     `{"attributes":[]}{}`,
		"too large":    `{"attributes":[` + strings.TrimSuffix(strings.Repeat(entry, maxReviewValues+1), ",") + `]}`,
	} {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t, nil)
			e.arks.handler = reviewsBody(body)
			for range 2 {
				_, _, err := e.client.OpenReviews(t.Context())
				require.Error(t, err)
			}
			assert.Equal(t, 2, e.arks.count())
		})
	}
	for _, code := range []int{http.StatusForbidden, http.StatusNotFound, http.StatusServiceUnavailable} {
		e := newEnv(t, nil)
		e.arks.handler = func(w http.ResponseWriter, _ *http.Request, _ int) { w.WriteHeader(code) }
		_, _, err := e.client.OpenReviews(t.Context())
		require.Error(t, err)
	}
}

// Any answer handed out, fresh or reused, still has a whole second to run, so
// a grant that expires with it is never already over. A closed report's values
// are gone at the first lookup after CacheTTL.
func TestOpenReviews_AnswerAlwaysOutlivesTheGrantCheck(t *testing.T) {
	for _, ttl := range []time.Duration{100 * time.Millisecond, time.Second, 5 * time.Second} {
		t.Run(ttl.String(), func(t *testing.T) {
			e := newEnv(t, func(c *Config) { c.CacheTTL = ttl })
			now := time.Unix(1_000, 950_000_000)
			e.client.now = func() time.Time { return now }
			e.arks.handler = reviewsBody(`{"attributes":[{"fqn":"https://a.net/attr/b/value/c","reportId":"r"}]}`)
			_, first, err := e.client.OpenReviews(t.Context())
			require.NoError(t, err)
			assert.Equal(t, now.Add(ttl+reviewGrantMargin), first)
			for start := now; now.Before(start.Add(2 * ttl)); now = now.Add(ttl / 20) {
				open, until, err := e.client.OpenReviews(t.Context())
				require.NoError(t, err)
				assert.Len(t, open, 1)
				assert.GreaterOrEqual(t, until.Sub(now), time.Second, "at %s", now)
			}
			e.arks.handler = reviewsBody(`{"attributes":[]}`)
			now = now.Add(ttl)
			open, _, err := e.client.OpenReviews(t.Context())
			require.NoError(t, err)
			assert.Empty(t, open, "the report was closed")
		})
	}
}

// A lookup that started earlier but answers later never replaces the newer
// answer.
func TestOpenReviews_SlowOlderAnswerIsNotKept(t *testing.T) {
	e := newEnv(t, nil)
	arrived, release := make(chan struct{}), make(chan struct{})
	e.arks.handler = func(w http.ResponseWriter, _ *http.Request, n int) {
		if n == 1 {
			close(arrived)
			<-release
			_, _ = w.Write([]byte(`{"attributes":[{"fqn":"https://a.net/attr/b/value/c","reportId":"r"}]}`))
			return
		}
		_, _ = w.Write([]byte(`{"attributes":[]}`))
	}
	done := make(chan error, 1)
	go func() {
		_, _, err := e.client.OpenReviews(t.Context())
		done <- err
	}()
	<-arrived
	open, _, err := e.client.OpenReviews(t.Context())
	require.NoError(t, err)
	assert.Empty(t, open)
	close(release)
	require.NoError(t, <-done)
	open, _, err = e.client.OpenReviews(t.Context())
	require.NoError(t, err)
	assert.Empty(t, open, "the newer answer stays")
	assert.Equal(t, 2, e.arks.count())
}

// The report's id is logged with each grant, so it is bounded too.
func TestOpenReviews_ReportIDIsBounded(t *testing.T) {
	e := newEnv(t, nil)
	e.arks.handler = reviewsBody(`{"attributes":[{"fqn":"https://arkavo.net/attr/purchase/value/abc","reportId":"r1\n` + strings.Repeat("A", 2800) + `"}]}`)
	open, _, err := e.client.OpenReviews(t.Context())
	require.NoError(t, err)
	id := open["https://arkavo.net/attr/purchase/value/abc"]
	assert.True(t, strings.HasPrefix(id, "r1?AAAA"), id)
	assert.LessOrEqual(t, len(id), 200)
}
