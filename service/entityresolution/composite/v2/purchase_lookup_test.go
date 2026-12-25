package composite

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/opentdf/platform/service/internal/denyreason"
	"github.com/opentdf/platform/service/internal/purchasestatus"
	"github.com/opentdf/platform/service/logger"
)

// identityStub answers the purchase lookup with status, for a caller that
// presents its service CWT the way identity reads it: in X-Auth-Token.
func identityStub(t *testing.T, status int) purchasestatus.Config {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/oauth/token" {
			_, _ = w.Write([]byte(`{"access_token":"service-cwt","expires_in":3600}`))
			return
		}
		if r.Header.Get("X-Auth-Token") != "service-cwt" {
			http.Error(w, "Missing token", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/accounts/"+creatorAccount+"/purchases/"+soldCreator {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.WriteHeader(status)
		if status == http.StatusOK {
			_, _ = fmt.Fprintf(w, `{"expires_at":%d}`, time.Now().Add(time.Hour).Unix())
		}
	}))
	t.Cleanup(srv.Close)
	return purchasestatus.Config{URL: srv.URL, ClientID: "opentdf-platform", ClientSecret: "s3cret-value"}
}

// What a person is told about another creator's content, for each answer of
// identity's, and what the log keeps of it: a status, only for a lookup that
// failed, and never an account id, the token or the secret.
func TestPurchase_IdentityAnswers(t *testing.T) {
	for status, tc := range map[int]struct{ reason, logged string }{
		http.StatusOK:                 {"", ""},
		http.StatusNotFound:           {denyreason.SubscriptionAvailable, ""},
		http.StatusForbidden:          {denyreason.Unavailable, "HTTP 403"},
		http.StatusServiceUnavailable: {denyreason.Unavailable, "HTTP 503"},
	} {
		t.Run(http.StatusText(status), func(t *testing.T) {
			var out bytes.Buffer
			log := &logger.Logger{Logger: slog.New(slog.NewTextHandler(&out, nil))}
			lookup, err := newPurchaseLookup(identityStub(t, status), log)
			require.NoError(t, err)

			ev := buyerEvidence(t, lookup, soldValue)
			_, granted := grantOf(ev, soldValue)
			assert.Equal(t, status == http.StatusOK, granted)
			if !granted {
				require.NotNil(t, ev.Notes)
				assert.Equal(t, tc.reason, denyreason.Reason(denyreason.Input{Notes: *ev.Notes, Values: []string{soldValue}}))
			}
			if tc.logged == "" {
				assert.Empty(t, out.String())
				return
			}
			assert.Contains(t, out.String(), "level=WARN")
			assert.Contains(t, out.String(), tc.logged)
			for _, private := range []string{creatorAccount, soldCreator, "service-cwt", "s3cret-value"} {
				assert.NotContains(t, out.String(), private)
			}
		})
	}
}

func TestNewPurchaseLookup_UnsetIsNil(t *testing.T) {
	lookup, err := newPurchaseLookup(purchasestatus.Config{}, testLogger(t))
	require.NoError(t, err)
	assert.Nil(t, lookup)
}
