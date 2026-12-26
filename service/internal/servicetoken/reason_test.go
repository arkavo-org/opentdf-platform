package servicetoken

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"testing/iotest"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

// Callers log a failed mint, and the endpoint can answer anything: none of it
// reaches the text, nor does the secret.
func TestToken_ErrorsQuoteNothing(t *testing.T) {
	long := "private" + strings.Repeat("A", 2800)
	quiet := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		for _, private := range []string{"private", "AAAA", "7777", testClientSecret, "://"} {
			assert.NotContains(t, err.Error(), private)
		}
		assert.True(t, strings.HasPrefix(err.Error(), "service token: "), err.Error())
		assert.LessOrEqual(t, len(err.Error()), 200)
	}
	for name, answer := range map[string]string{
		"trailer":     "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\n{\"\r\n0\r\n" + long + "\r\n\r\n",
		"header":      "HTTP/1.1 200 OK\r\n" + long + "\r\n\r\n",
		"status line": "HTTP/1.1 " + long + "\r\n\r\n",
		"number":      "HTTP/1.1 200 OK\r\n\r\n{\"expires_in\":1." + strings.Repeat("7", 2800) + "}",
		"closed":      "",
	} {
		t.Run(name, func(t *testing.T) {
			m, _ := newTestMinter(t, raw(answer))
			_, err := m.Token(t.Context(), false)
			quiet(t, err)
		})
	}
	t.Run("goaway", func(t *testing.T) {
		m, _ := newTestMinter(t, http.NotFoundHandler())
		m.http.Transport = brokenBody{errors.New("http2: server sent GOAWAY; debug=" + long)}
		_, err := m.Token(t.Context(), false)
		quiet(t, err)
	})
}

// brokenBody answers 200 with a body whose read fails with err.
type brokenBody struct{ err error }

func (b brokenBody) RoundTrip(r *http.Request) (*http.Response, error) {
	body := io.MultiReader(strings.NewReader("{"), iotest.ErrReader(b.err))
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body), Request: r}, nil
}

// A long configured host is cut, and why the connection failed is kept.
func TestToken_LongHostKeepsTheReason(t *testing.T) {
	host := strings.Repeat(strings.Repeat("h", 60)+".", 4) + "invalid"
	refused := &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: host}}
	m := New(Config{TokenURL: "https://" + host + "/oauth/token"}, &http.Client{Transport: &http.Transport{
		DialContext: func(context.Context, string, string) (net.Conn, error) { return nil, refused },
	}})
	_, err := m.Token(t.Context(), false)
	require.ErrorContains(t, err, "service token: dial tcp: lookup hhhh")
	assert.True(t, strings.HasSuffix(err.Error(), "no such host"), err.Error())
	assert.LessOrEqual(t, len(err.Error()), 200)
	var op *net.OpError
	require.ErrorAs(t, err, &op)
}

func TestBounded(t *testing.T) {
	require.NoError(t, Bounded(nil))
	short := errors.New(strings.Repeat("a", 200))
	assert.Equal(t, short.Error(), Bounded(short).Error())
	long := errors.New(strings.Repeat("é", 101) + "end")
	got := Bounded(long).Error()
	assert.LessOrEqual(t, len(got), 200)
	assert.True(t, strings.HasSuffix(got, "end"))
	assert.Equal(t, strings.ToValidUTF8(got, "?"), got, "no letter is split")
	require.ErrorIs(t, Bounded(long), long)
}

func TestText(t *testing.T) {
	for in, want := range map[string]string{
		"":                       "",
		"2026-10-25T00:00:00Z":   "2026-10-25T00:00:00Z",
		"r 1 é":                  "r 1 é",
		"a\nlevel=INFO\r\tb\x00": "a?level=INFO??b?",
		"a\u2028b\u202ec\u200bd": "a?b?c?d",
		"a\x1b[31mb\xff":         "a?[31mb?",
	} {
		assert.Equal(t, want, Text(in), "%q", in)
	}
	assert.Equal(t, strings.Repeat("a", 200), Text(strings.Repeat("a", 200)))
	got := Text(strings.Repeat("é", 2000) + "\nend")
	assert.LessOrEqual(t, len(got), 200)
	assert.True(t, strings.HasSuffix(got, "?end"), got)
}

// A caller that gave up can still be told from a service that failed.
func TestReason_KeepsCanceled(t *testing.T) {
	err := fmt.Errorf("agent status: %w", Reason(&url.Error{Op: "Get", URL: "http://x", Err: context.Canceled}))
	require.ErrorIs(t, err, context.Canceled)
	long := fmt.Errorf("%s: %w", strings.Repeat("a", 2800), Reason(context.Canceled))
	require.ErrorIs(t, Bounded(long), context.Canceled)
}
