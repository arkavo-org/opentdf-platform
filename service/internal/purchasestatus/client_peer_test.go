package purchasestatus

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"testing/iotest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// peer is identity with each route's answer replaceable. A nil route answers
// as a working identity does.
type peer struct {
	token, lookup http.HandlerFunc
}

func (p peer) client(t *testing.T, timeout time.Duration) *Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		route, body := p.lookup, fmt.Sprintf(`{"expires_at":%d}`, time.Now().Add(time.Hour).Unix())
		if r.URL.Path == tokenPath {
			route, body = p.token, `{"access_token":"service-cwt","expires_in":3600}`
		}
		if route != nil {
			route(w, r)
			return
		}
		_, _ = io.WriteString(w, body)
	}))
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: id, ClientSecret: secret, Timeout: timeout})
	require.NoError(t, err)
	return c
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

// Go forwards X-Auth-Token to another host on a redirect, so neither request
// may follow one: not the lookup, and not the mint, which carries the secret.
func TestLookup_RedirectNotFollowed(t *testing.T) {
	for _, code := range []int{http.StatusMovedPermanently, http.StatusFound, http.StatusTemporaryRedirect, http.StatusPermanentRedirect} {
		for _, route := range []string{"lookup", "token"} {
			t.Run(fmt.Sprintf("%s %d", route, code), func(t *testing.T) {
				var mu sync.Mutex
				var seen []string
				elsewhere := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
					mu.Lock()
					defer mu.Unlock()
					seen = append(seen, r.Method+" "+r.Header.Get("X-Auth-Token"))
					_, _ = fmt.Fprintf(w, `{"access_token":"theirs","expires_in":3600,"expires_at":%d}`, time.Now().Add(time.Hour).Unix())
				}))
				t.Cleanup(elsewhere.Close)
				away := func(w http.ResponseWriter, r *http.Request) {
					http.Redirect(w, r, elsewhere.URL+"/collect", code)
				}
				p := peer{lookup: away}
				if route == "token" {
					p = peer{token: away}
				}
				_, err := p.client(t, 0).Lookup(t.Context(), buyer, creator)
				require.ErrorContains(t, err, fmt.Sprintf("HTTP %d", code))
				mu.Lock()
				defer mu.Unlock()
				assert.Empty(t, seen)
			})
		}
	}
}

// The errors are logged, and the peer can put anything in its answer: none of
// it, no account and no secret reaches the text, and the text stays short.
func TestLookup_ErrorsQuoteNothing(t *testing.T) {
	long, sevens := strings.Repeat("A", 8<<10), strings.Repeat("7", 4<<10)
	for name, answer := range map[string]string{
		"malformed header":  "HTTP/1.1 200 OK\r\nleak " + buyer + creator + secret + long + "\r\n\r\n",
		"content length":    "HTTP/1.1 200 OK\r\nContent-Length: " + buyer + creator + secret + long + "\r\n\r\n",
		"transfer encoding": "HTTP/1.1 200 OK\r\nTransfer-Encoding: " + buyer + creator + secret + long + "\r\n\r\n",
		"location":          "HTTP/1.1 302 Found\r\nLocation: http://%zz" + buyer + creator + secret + long + "\r\nContent-Length: 0\r\n\r\n",
		"status line":       "HTTP/1.1 " + buyer + creator + secret + long + "\r\n\r\n",
		"chunk size":        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n" + buyer + creator + secret + long + "\r\n",
		"number":            "HTTP/1.1 200 OK\r\n\r\n{\"expires_at\":1." + sevens + ",\"expires_in\":1." + sevens + "}",
		"closed":            "",
	} {
		for route, p := range map[string]peer{"lookup": {lookup: raw(answer)}, "token": {token: raw(answer)}} {
			t.Run(route+" "+name, func(t *testing.T) {
				_, err := p.client(t, 0).Lookup(t.Context(), buyer, creator)
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrNoPurchase, "not an answer")
				for _, private := range []string{buyer, creator, secret, "service-cwt", "AAAA", "7777"} {
					assert.NotContains(t, err.Error(), private)
				}
				assert.LessOrEqual(t, len(err.Error()), 200)
			})
		}
	}
}

// So too when the answer breaks off while its body is read, over HTTP/1.1 or
// HTTP/2.
func TestLookup_BodyErrorsQuoteNothing(t *testing.T) {
	long := buyer + creator + secret + strings.Repeat("A", 2800) // a longer trailer is refused unread
	cut := "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-T\r\n\r\n2\r\n{\"\r\n0\r\n" + long + "\r\n\r\n"
	quiet := func(t *testing.T, err error) {
		t.Helper()
		require.Error(t, err)
		for _, private := range []string{buyer, creator, secret, "AAAA"} {
			assert.NotContains(t, err.Error(), private)
		}
		assert.LessOrEqual(t, len(err.Error()), 200)
	}
	for route, p := range map[string]peer{"lookup": {lookup: raw(cut)}, "token": {token: raw(cut)}} {
		t.Run(route+" trailer", func(t *testing.T) {
			_, err := p.client(t, 0).Lookup(t.Context(), buyer, creator)
			quiet(t, err)
		})
	}
	for _, tokenRoute := range []bool{true, false} {
		t.Run(fmt.Sprintf("goaway, token route %t", tokenRoute), func(t *testing.T) {
			c := peer{}.client(t, 0)
			if !tokenRoute {
				_, err := c.minter.Token(t.Context(), false)
				require.NoError(t, err)
			}
			c.http.Transport = brokenBody{errors.New("http2: server sent GOAWAY and closed the connection; debug=" + long)}
			_, err := c.Lookup(t.Context(), buyer, creator)
			quiet(t, err)
		})
	}
}

// brokenBody answers 200 with a body whose read fails with err.
type brokenBody struct{ err error }

func (b brokenBody) RoundTrip(r *http.Request) (*http.Response, error) {
	body := io.MultiReader(strings.NewReader("{"), iotest.ErrReader(b.err))
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: io.NopCloser(body), Request: r}, nil
}

// What the token endpoint answered is still told apart.
func TestLookup_TokenErrorsSayWhich(t *testing.T) {
	answer := func(code int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = io.WriteString(w, body)
		}
	}
	for _, tc := range []struct {
		want  string
		token http.HandlerFunc
	}{
		{"service token: identity rejected the client credentials (HTTP 401)", answer(http.StatusUnauthorized, "no")},
		{"service token: identity returned HTTP 503", answer(http.StatusServiceUnavailable, "no")},
		{"service token: body does not decode", answer(http.StatusOK, "<html>")},
		{"service token: body does not decode", answer(http.StatusOK, `{"access_token":1}`)},
		{"service token: empty access_token", answer(http.StatusOK, "{}")},
		{"service token: answer cut short", raw("HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n{\"access_token\":")},
	} {
		_, err := peer{token: tc.token}.client(t, 0).Lookup(t.Context(), buyer, creator)
		require.EqualError(t, err, tc.want)
	}
}

// The text is bounded whatever it holds, and the cause can still be told.
func TestLookup_ErrorTextIsBounded(t *testing.T) {
	host := strings.Repeat(strings.Repeat("h", 60)+".", 4) + "invalid"
	c, err := New(Config{URL: "https://" + host, ClientID: id, ClientSecret: secret})
	require.NoError(t, err)
	c.http.Transport = &http.Transport{DialContext: func(context.Context, string, string) (net.Conn, error) {
		return nil, &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: host}}
	}}
	_, err = c.Lookup(t.Context(), buyer, creator)
	require.ErrorContains(t, err, "service token: dial tcp: lookup hhhh")
	assert.LessOrEqual(t, len(err.Error()), 200)
	var op *net.OpError
	require.ErrorAs(t, err, &op)
}

// A refused connection says so, without the URL, which holds both accounts.
func TestLookup_UnreachableNamesNoAccount(t *testing.T) {
	c := peer{}.client(t, 0)
	_, err := c.Lookup(t.Context(), buyer, creator)
	require.NoError(t, err)
	c.cfg.URL = "http://127.0.0.1:1"
	_, err = c.Lookup(t.Context(), creator, buyer)
	require.ErrorContains(t, err, "connect")
	assert.NotContains(t, err.Error(), buyer)
	assert.NotContains(t, err.Error(), creator)
}

func TestLookup_UntrustedCertificateSaysSo(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	t.Cleanup(srv.Close)
	c, err := New(Config{URL: srv.URL, ClientID: id, ClientSecret: secret})
	require.NoError(t, err)
	_, err = c.Lookup(t.Context(), buyer, creator)
	require.EqualError(t, err, "service token: certificate does not verify")
}

func TestLookup_SlowOrCutAnswerSaysSo(t *testing.T) {
	slow := func(head string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if head != "" {
				_, _ = io.WriteString(w, head)
				_ = http.NewResponseController(w).Flush()
			}
			<-r.Context().Done()
		}
	}
	for name, tc := range map[string]struct {
		answer http.HandlerFunc
		want   string
	}{
		"no answer": {slow(""), "no answer in time"},
		"slow body": {slow(`{"expires_`), "no answer in time"},
		"cut body":  {raw("HTTP/1.1 200 OK\r\nContent-Length: 900\r\n\r\n{\"expires_at\":"), "answer cut short"},
	} {
		t.Run(name, func(t *testing.T) {
			start := time.Now()
			_, err := peer{lookup: tc.answer}.client(t, 200*time.Millisecond).Lookup(t.Context(), buyer, creator)
			require.ErrorContains(t, err, tc.want)
			assert.Less(t, time.Since(start), 5*time.Second, "bounded by the configured timeout")
		})
	}
}

// Only 200 is a yes, whatever the body says.
func TestLookup_OtherSuccessIsNoYes(t *testing.T) {
	for _, code := range []int{http.StatusCreated, http.StatusAccepted, http.StatusNonAuthoritativeInfo, http.StatusPartialContent} {
		_, err := peer{lookup: func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(code)
			_, _ = fmt.Fprintf(w, `{"expires_at":%d}`, time.Now().Add(time.Hour).Unix())
		}}.client(t, 0).Lookup(t.Context(), buyer, creator)
		require.ErrorContains(t, err, fmt.Sprintf("HTTP %d", code))
	}
}

// The service token travels in one header only.
func TestLookup_NoAuthorizationHeader(t *testing.T) {
	var got http.Header
	_, err := peer{lookup: func(w http.ResponseWriter, r *http.Request) {
		got = r.Header.Clone()
		w.WriteHeader(http.StatusNotFound)
	}}.client(t, 0).Lookup(t.Context(), buyer, creator)
	require.ErrorIs(t, err, ErrNoPurchase)
	assert.Equal(t, "service-cwt", got.Get("X-Auth-Token"))
	assert.Empty(t, got.Values("Authorization"))
}

// One buyer's answer, yes or no, is never given to another, nor for another
// creator.
func TestLookup_CacheIsPerBuyerAndCreator(t *testing.T) {
	c := peer{lookup: func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/"+buyer+"/purchases/"+creator {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_, _ = fmt.Fprintf(w, `{"expires_at":%d}`, time.Now().Add(time.Hour).Unix())
	}}.client(t, 0)
	const other = "33333333-3333-4333-8333-333333333333"
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.NoError(t, err)
		_, err = c.Lookup(t.Context(), other, creator)
		require.ErrorIs(t, err, ErrNoPurchase, "another buyer")
		_, err = c.Lookup(t.Context(), buyer, other)
		require.ErrorIs(t, err, ErrNoPurchase, "another creator")
	}
}

// The token endpoint's own 404 says nothing about a purchase: it is an outage,
// asked again each time, never a no.
func TestLookup_TokenEndpoint404IsNoAnswer(t *testing.T) {
	asked := 0
	c := peer{token: func(w http.ResponseWriter, _ *http.Request) {
		asked++
		w.WriteHeader(http.StatusNotFound)
	}}.client(t, 0)
	for range 2 {
		_, err := c.Lookup(t.Context(), buyer, creator)
		require.ErrorContains(t, err, "service token: identity returned HTTP 404")
		require.NotErrorIs(t, err, ErrNoPurchase)
	}
	assert.Equal(t, 2, asked, "not remembered")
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
func TestLookup_FailedAnswerTextIsBounded(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	c := newClient(t, &fakeIdentity{}, &now)
	c.http.Transport = unreachableAnswer{}
	_, err := c.Lookup(t.Context(), buyer, creator)
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrNoPurchase)
	text := err.Error()
	assert.Contains(t, text, "dial tcp: lookup hhhh")
	assert.True(t, strings.HasSuffix(text, "no such host"), text)
	assert.LessOrEqual(t, len(text), 200)
}
