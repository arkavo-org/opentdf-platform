package access

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	ersV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	authorizationV2 "github.com/opentdf/platform/service/authorization/v2"
	"github.com/opentdf/platform/service/internal/server"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/encoding/protojson"
)

const (
	viewer       = "5a5a5a5a-1111-4111-8111-111111111111"
	creatorValue = "https://arkavo.net/attr/official/value/c0c0c0c0-3333-4333-8333-333333333333"
	campaignOne  = "https://patreon.arkavo.com/attr/campaign/value/1234567"
	tierOne      = "https://patreon.arkavo.com/attr/campaign-tier/value/1234567_gold"
	categoryNone = "https://arkavo.net/attr/content-category/value/none"
)

// catalogPolicyBody is a policy as a catalog's envelope and entries carry it.
func catalogPolicyBody(id uuid.UUID, values ...string) []byte {
	attrs := make([]string, len(values))
	for i, v := range values {
		attrs[i] = `{"attribute":"` + v + `","displayName":"","isDefault":false,"pubKey":"","kasUrl":""}`
	}
	return policyJSONBody(`{"uuid":"` + id.String() + `","body":{"dataAttributes":[` + strings.Join(attrs, ",") + `],"dissem":[]}}`)
}

func TestIsCatalogPolicy(t *testing.T) {
	id := uuid.New()
	for name, values := range map[string][]string{
		"official":                     {creatorValue},
		"official and purchase":        {creatorValue, strings.Replace(creatorValue, "official", "purchase", 1)},
		"creator":                      {strings.Replace(creatorValue, "official", "creator", 1)},
		"campaign":                     {campaignOne},
		"campaign and tier":            {campaignOne, tierOne},
		"entry of a checked recording": {campaignOne, tierOne, categoryNone},
	} {
		t.Run(name, func(t *testing.T) {
			creator, ok := isCatalogPolicy(string(catalogPolicyBody(id, values...)))
			assert.True(t, ok)
			assert.Equal(t, values[0], creator)
		})
	}

	attr := `{"attribute":"` + creatorValue + `"}`
	head := `{"uuid":"` + id.String() + `",`
	_, ok := isCatalogPolicy(string(policyJSONBody(head + `"body":{"dataAttributes":[` + attr + `]}}`)))
	assert.True(t, ok, "dissem may be absent")

	for name, raw := range map[string]string{
		"another attribute":       head + `"body":{"dataAttributes":[` + attr + `,{"attribute":"https://arkavo.net/attr/other/value/x"}],"dissem":[]}}`,
		"only a category":         head + `"body":{"dataAttributes":[{"attribute":"` + categoryNone + `"}],"dissem":[]}}`,
		"no attribute":            head + `"body":{"dataAttributes":[],"dissem":[]}}`,
		"null attributes":         head + `"body":{"dataAttributes":null,"dissem":[]}}`,
		"empty body":              head + `"body":{}}`,
		"no body":                 `{"uuid":"` + id.String() + `"}`,
		"dissem":                  head + `"body":{"dataAttributes":[` + attr + `],"dissem":["someone"]}}`,
		"media mark":              head + `"arkavo:media":{},"body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"null mark":               head + `"arkavo:media":null,"body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"any other member":        head + `"extra":1,"body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"another member in body":  head + `"body":{"extra":1,"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"another member in value": head + `"body":{"dataAttributes":[{"attribute":"` + creatorValue + `","extra":1}],"dissem":[]}}`,
		"member in another case":  head + `"Body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"not a uuid":              `{"uuid":"x","body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"repeated member":         head + `"body":{},"body":{"dataAttributes":[` + attr + `],"dissem":[]}}`,
		"not json":                `nope`,
	} {
		t.Run(name, func(t *testing.T) {
			_, counted := isCatalogPolicy(string(policyJSONBody(raw)))
			assert.False(t, counted)
		})
	}
	_, ok = isCatalogPolicy("%%%")
	assert.False(t, ok, "not base64")
}

// answeringAuthz permits what permit says, or fails with err, and remembers
// how the question arrived.
type answeringAuthz struct {
	sdkconnect.AuthorizationServiceClientV2
	permit func(*authzV2.Resource) bool
	err    error
	panics bool
	mode   audit.ReadMode
}

func (a *answeringAuthz) GetDecision(ctx context.Context, req *authzV2.GetDecisionRequest) (*authzV2.GetDecisionResponse, error) {
	if err := a.asked(ctx); err != nil {
		return nil, err
	}
	return &authzV2.GetDecisionResponse{Decision: a.decide(req.GetResource())}, nil
}

func (a *answeringAuthz) GetDecisionMultiResource(ctx context.Context, req *authzV2.GetDecisionMultiResourceRequest) (*authzV2.GetDecisionMultiResourceResponse, error) {
	if err := a.asked(ctx); err != nil {
		return nil, err
	}
	out := &authzV2.GetDecisionMultiResourceResponse{}
	for _, r := range req.GetResources() {
		out.ResourceDecisions = append(out.ResourceDecisions, a.decide(r))
	}
	return out, nil
}

func (a *answeringAuthz) decide(r *authzV2.Resource) *authzV2.ResourceDecision {
	d := authzV2.Decision_DECISION_DENY
	if a.permit(r) {
		d = authzV2.Decision_DECISION_PERMIT
	}
	return &authzV2.ResourceDecision{EphemeralResourceId: r.GetEphemeralId(), Decision: d}
}

func (a *answeringAuthz) asked(ctx context.Context) error {
	a.mode = audit.ReadModeOf(ctx)
	if a.panics {
		panic(errors.New("boom " + viewer))
	}
	return a.err
}

func permitAll(*authzV2.Resource) bool  { return true }
func permitNone(*authzV2.Resource) bool { return false }

type countingKAS struct {
	*Provider
	key    *mlkem.EncapsulationKey1024
	buf    *bytes.Buffer
	authz  *answeringAuthz
	counts *audit.CatalogReads
	// sub and account are who the bearer token names.
	sub, account string
}

// newCountingKAS is a key service with an ML-KEM key and catalog reads set as
// cfg says, logging everything from TRACE up the way the platform's logger
// does.
func newCountingKAS(t *testing.T, cfg audit.CatalogReadsConfig) *countingKAS {
	t.Helper()
	p, dk := newMLKEMProvider(t, true)
	k := countingWith(t, p, cfg)
	k.key = dk.EncapsulationKey()
	return k
}

func countingWith(t *testing.T, p *Provider, cfg audit.CatalogReadsConfig) *countingKAS {
	t.Helper()
	buf := &bytes.Buffer{}
	base := slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: logger.LevelTrace, ReplaceAttr: audit.ReplaceAttrAuditLevel})
	p.Logger = &logger.Logger{Logger: slog.New(logger.NewContextHandler(base)), Audit: audit.CreateAuditLogger(*slog.New(base))}
	counts, err := audit.NewCatalogReads(cfg, slog.New(base))
	require.NoError(t, err)
	p.Logger.Audit.SetCatalogReads(counts)
	authz := &answeringAuthz{permit: permitAll}
	p.SDK = &otdf.SDK{AuthorizationV2: authz}
	return &countingKAS{Provider: p, buf: buf, authz: authz, counts: counts, sub: viewer}
}

// request asks for one key, wrapped with ML-KEM, of a policy.
func (k *countingKAS) request(t *testing.T, body []byte, policyID, kaoID string) *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	t.Helper()
	req := mlkemRewrapRequest(t, k.key, "mlkem1")
	req.Policy = &kaspb.UnsignedRewrapRequest_WithPolicy{Id: policyID, Body: string(body)}
	kao := req.GetKeyAccessObjects()[0]
	kao.KeyAccessObjectId = kaoID
	mac := hmac.New(sha256.New, []byte("0123456789abcdef0123456789abcdef"))
	mac.Write(body)
	kao.KeyAccessObject.PolicyBinding.Hash = base64.StdEncoding.EncodeToString(mac.Sum(nil))
	return req
}

func counted() audit.CatalogReadsConfig {
	return audit.CatalogReadsConfig{Count: true, Clients: []string{"client:catalog-node"}}
}

// rewrap runs the whole Rewrap handler for viewer and returns every line it
// wrote, then the counts.
func (k *countingKAS) rewrap(t *testing.T, reqs ...*kaspb.UnsignedRewrapRequest_WithPolicyRequest) (string, []map[string]any) {
	t.Helper()
	return k.rewrapSRT(t, signedRequest(t, reqs...))
}

func signedRequest(t *testing.T, reqs ...*kaspb.UnsignedRewrapRequest_WithPolicyRequest) string {
	t.Helper()
	body, err := protojson.Marshal(&kaspb.UnsignedRewrapRequest{ClientPublicKey: rsaPublic, Requests: reqs})
	require.NoError(t, err)
	tok := jwt.New()
	require.NoError(t, tok.Set("requestBody", string(body)))
	srt, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, entityPrivateKey(t)))
	require.NoError(t, err)
	return string(srt)
}

// send runs the handler and returns the lines it wrote.
func (k *countingKAS) send(t *testing.T, srt string) string {
	t.Helper()
	k.buf.Reset()
	bearer := jwt.New()
	require.NoError(t, bearer.Set(jwt.SubjectKey, k.sub))
	if k.account != "" {
		require.NoError(t, bearer.Set("arkavo_account_id", k.account))
	}
	ctx := audit.ContextWithActorID(t.Context(), k.sub)
	ctx = ctxAuth.ContextWithAuthNInfo(ctx, nil, bearer, "raw-bearer")
	next := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		_, err := k.Rewrap(ctx, connect.NewRequest(&kaspb.RewrapRequest{SignedRequestToken: srt}))
		return connect.NewResponse(&kaspb.RewrapResponse{}), err
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = audit.ContextServerInterceptor(k.Logger.Logger)(next)(ctx, connect.NewRequest(&kaspb.RewrapRequest{}))
	}()
	return k.buf.String()
}

func (k *countingKAS) rewrapSRT(t *testing.T, srt string) (string, []map[string]any) {
	t.Helper()
	lines := k.send(t, srt)
	k.buf.Reset()
	k.counts.Flush()
	var counts []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(k.buf.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		assert.Equal(t, "catalog reads", m["msg"])
		counts = append(counts, m)
	}
	assertNames(t, k.buf.String(), false)
	return lines, counts
}

// assertNames checks whether out names the viewer or the catalog.
func assertNames(t *testing.T, out string, want bool, policies ...uuid.UUID) {
	t.Helper()
	names := []string{viewer, "c0c0c0c0", "1234567"}
	for _, id := range policies {
		names = append(names, id.String())
	}
	found := false
	for _, n := range names {
		if !want {
			assert.NotContains(t, out, n)
		}
		found = found || strings.Contains(out, n)
	}
	if want {
		assert.True(t, found, "expected a full record")
		assert.Contains(t, out, viewer)
	}
}

func TestACatalogOpeningIsCountedNotLogged(t *testing.T) {
	envelope, one, two := uuid.New(), uuid.New(), uuid.New()
	for name, reqs := range map[string]func(k *countingKAS) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		"envelope": func(k *countingKAS) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{k.request(t, catalogPolicyBody(envelope, creatorValue), "p", "kao")}
		},
		"entries": func(k *countingKAS) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
				k.request(t, catalogPolicyBody(one, campaignOne, tierOne, categoryNone), "p1", "kao-1"),
				k.request(t, catalogPolicyBody(two, campaignOne, tierOne), "p2", "kao-2"),
			}
		},
	} {
		for outcome, set := range map[string]func(*answeringAuthz){
			"allowed": func(*answeringAuthz) {},
			"refused": func(a *answeringAuthz) { a.permit = permitNone },
			"error":   func(a *answeringAuthz) { a.err = errors.New("failed for " + viewer + " on " + creatorValue) },
			"panic":   func(a *answeringAuthz) { a.panics = true },
		} {
			t.Run(name+" "+outcome, func(t *testing.T) {
				k := newCountingKAS(t, counted())
				set(k.authz)
				lines, counts := k.rewrap(t, reqs(k)...)

				assertNames(t, lines, false, envelope, one, two)
				assert.NotContains(t, lines, "AUDIT")
				assert.Equal(t, audit.ReadCounted, k.authz.mode, "the decision asked for is counted too")
				want := outcome
				if outcome == "panic" {
					want = "error"
				}
				require.Len(t, counts, 1)
				assert.Equal(t, "key", counts[0]["kind"])
				assert.Equal(t, want, counts[0]["result"])
				assert.InDelta(t, 1, counts[0]["count"], 0, "one opening, however many keys")
			})
		}
	}
}

func TestABrokenCatalogRequestNamesTheCallerOnly(t *testing.T) {
	id := uuid.New()
	k := newCountingKAS(t, counted())
	req := k.request(t, catalogPolicyBody(id, creatorValue), "p-"+id.String(), "kao")
	req.GetKeyAccessObjects()[0].GetKeyAccessObject().WrappedKey = []byte("broken")
	lines, counts := k.rewrap(t, req)
	assertCallerOnly(t, lines, id)
	require.Len(t, counts, 1)
	assert.Equal(t, "error", counts[0]["result"])

	lines, counts = k.rewrapSRT(t, "not a token")
	assertNames(t, lines, false, id)
	assert.Empty(t, counts, "nothing says it was a catalog read")
}

func TestAnyOtherPolicyLogsTheWholeRequest(t *testing.T) {
	envelope, recording := uuid.New(), uuid.New()
	for name, body := range map[string][]byte{
		"recording with a media mark": policyJSONBody(`{"uuid":"` + recording.String() + `","arkavo:media":{},"body":{"dataAttributes":[{"attribute":"` + creatorValue + `"}],"dissem":[]}}`),
		"recording with no audience":  catalogPolicyBody(recording, categoryNone),
		"licensed recording":          policyJSONBody(`{"uuid":"` + recording.String() + `","arkavo:components":[],"body":{"dataAttributes":[{"attribute":"` + creatorValue + `"}],"dissem":[]}}`),
	} {
		for _, withEnvelope := range []bool{false, true} {
			t.Run(name, func(t *testing.T) {
				k := newCountingKAS(t, counted())
				reqs := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{k.request(t, body, "p", "kao")}
				if withEnvelope {
					reqs = append(reqs, k.request(t, catalogPolicyBody(envelope, creatorValue), "p2", "kao-2"))
				}
				lines, counts := k.rewrap(t, reqs...)
				assertNames(t, lines, true, recording)
				assert.Contains(t, lines, recording.String())
				assert.Contains(t, lines, "AUDIT")
				if withEnvelope {
					assert.Contains(t, lines, envelope.String())
				}
				assert.Empty(t, counts)
			})
		}
	}
}

// Recordings from before the catalogs' ML-KEM keys may have a policy like a
// catalog's: anything not wrapped with ML-KEM is logged.
func TestAnOlderKeyLogsTheRequest(t *testing.T) {
	id := uuid.New()
	k := countingWith(t, takedownKAS(t), counted())
	lines, counts := k.rewrap(t, requestWithBody(t, catalogPolicyBody(id, creatorValue), "p", "kao"))
	assertNames(t, lines, true, id)
	assert.Contains(t, lines, id.String())
	assert.Contains(t, lines, "AUDIT")
	assert.Empty(t, counts)
}

// A taken-down envelope or entry is a refused read like any other.
func TestATakenDownCatalogIsCountedAsRefused(t *testing.T) {
	down, other, third := uuid.New(), uuid.New(), uuid.New()
	entry := []string{campaignOne, tierOne, categoryNone}
	for name, tc := range map[string]struct {
		ids    []uuid.UUID
		values []string
		want   map[string]string
	}{
		"envelope":                 {[]uuid.UUID{down}, []string{creatorValue}, map[string]string{"refused": "taken down"}},
		"envelope with a category": {[]uuid.UUID{down}, []string{creatorValue, categoryNone}, map[string]string{"refused": "taken down"}},
		"one entry":                {[]uuid.UUID{down}, entry, map[string]string{"refused": "taken down"}},
		"among others":             {[]uuid.UUID{other, down, third}, entry, map[string]string{"refused": "taken down", "allowed": ""}},
	} {
		t.Run(name, func(t *testing.T) {
			k := newCountingKAS(t, counted())
			withLoadedTakedowns(t, k.Provider, down.String())
			var reqs []*kaspb.UnsignedRewrapRequest_WithPolicyRequest
			for _, id := range tc.ids {
				reqs = append(reqs, k.request(t, catalogPolicyBody(id, tc.values...), "p-"+id.String(), "kao-"+id.String()))
			}
			lines, counts := k.rewrap(t, reqs...)
			assertNames(t, lines, false, tc.ids...)
			assert.NotContains(t, lines, "AUDIT")
			got := map[string]string{}
			for _, c := range counts {
				reason, _ := c["reason"].(string)
				result, _ := c["result"].(string)
				got[result] = reason
				assert.InDelta(t, 1, c["count"], 0)
			}
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestATakenDownCatalogNamesItsCreatorFromTheFloor(t *testing.T) {
	down := uuid.New()
	k := newCountingKAS(t, counted())
	withLoadedTakedowns(t, k.Provider, down.String())
	srt := signedRequest(t, k.request(t, catalogPolicyBody(down, creatorValue), "p", "kao"))
	for n := range 5 {
		k.sub = fmt.Sprintf("viewer-%d", n)
		assert.NotContains(t, k.send(t, srt), k.sub)
	}
	k.buf.Reset()
	k.counts.Flush()
	assert.Contains(t, k.buf.String(), `"count":5,"reason":"taken down","creator":"`+creatorValue)
}

func TestATakenDownRecordingIsLogged(t *testing.T) {
	down := uuid.New()
	k := newCountingKAS(t, counted())
	withLoadedTakedowns(t, k.Provider, down.String())
	body := policyJSONBody(`{"uuid":"` + down.String() + `","arkavo:media":{},"body":{"dataAttributes":[{"attribute":"` + creatorValue + `"}],"dissem":[]}}`)
	lines, counts := k.rewrap(t, k.request(t, body, "p", "kao"))
	assertNames(t, lines, true, down)
	assert.Contains(t, lines, errWordContentRemoved)
	assert.Contains(t, lines, down.String())
	assert.Contains(t, lines, "AUDIT")
	assert.Empty(t, counts)
}

func TestATakenDownCatalogIsLoggedWhenRefusalsAre(t *testing.T) {
	down := uuid.New()
	cfg := counted()
	cfg.LogRefusals = true
	k := newCountingKAS(t, cfg)
	withLoadedTakedowns(t, k.Provider, down.String())
	lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(down, creatorValue), "p", "kao"))
	assertNames(t, lines, true, down)
	assert.Contains(t, lines, errWordContentRemoved)
	assert.Contains(t, lines, down.String())
	require.Len(t, counts, 1)
	assert.Equal(t, "refused", counts[0]["result"])
}

func TestALargeBatchOfEntriesIsOneRead(t *testing.T) {
	k := newCountingKAS(t, counted())
	k.MaxMLKEMKAOsPerRequest = 1000
	ids := make([]uuid.UUID, 1000)
	reqs := make([]*kaspb.UnsignedRewrapRequest_WithPolicyRequest, len(ids))
	for i := range ids {
		ids[i] = uuid.New()
		reqs[i] = k.request(t, catalogPolicyBody(ids[i], campaignOne, tierOne, categoryNone), "p-"+ids[i].String(), "kao")
	}
	lines, counts := k.rewrap(t, reqs...)
	assertNames(t, lines, false, ids[0], ids[999])
	assert.NotContains(t, lines, "AUDIT")
	require.Len(t, counts, 1)
	assert.Equal(t, "allowed", counts[0]["result"])
	assert.InDelta(t, 1, counts[0]["count"], 0)
}

// assertCallerOnly checks that lines has one record that names the viewer, and
// nothing that says what was asked for.
func assertCallerOnly(t *testing.T, lines string, policies ...uuid.UUID) {
	t.Helper()
	assert.Equal(t, 1, strings.Count(lines, viewer))
	assert.Equal(t, 1, strings.Count(lines, "AUDIT"))
	assert.Contains(t, lines, `"msg":"catalog key request failed"`)
	names := []string{"c0c0c0c0", "1234567", "p-", "kao-", "mlkem1"}
	for _, id := range policies {
		names = append(names, id.String())
	}
	for _, n := range names {
		assert.NotContains(t, lines, n)
	}
}

func TestAFailedCatalogRequestKeepsTheCaller(t *testing.T) {
	id, other := uuid.New(), uuid.New()
	for name, tc := range map[string]struct {
		set    func(k *countingKAS, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest
		reason string
	}{
		"another policy's binding": {func(_ *countingKAS, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			req.Policy.Body = string(catalogPolicyBody(other, creatorValue))
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{req}
		}, "invalid request"},
		"a policy id used twice": {func(_ *countingKAS, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{req, req}
		}, "invalid request"},
		"too many keys": {func(k *countingKAS, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			k.MaxMLKEMKAOsPerRequest = 1
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{req, req}
		}, "invalid request"},
		"refused by a check": {func(k *countingKAS, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
			k.RewrapChecks = []RewrapCheck{RewrapCheckFunc{CheckName: "volume", Func: func(context.Context, *RewrapCheckRequest) error {
				return RefuseRewrap("too much of " + creatorValue)
			}}}
			return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{req}
		}, "refused by a check"},
	} {
		t.Run(name, func(t *testing.T) {
			k := newCountingKAS(t, counted())
			reqs := tc.set(k, k.request(t, catalogPolicyBody(id, creatorValue), "p-"+id.String(), "kao-1"))
			lines, counts := k.rewrap(t, reqs...)
			assertCallerOnly(t, lines, id, other)
			assert.Contains(t, lines, `"reason":"`+tc.reason+`"`)
			require.Len(t, counts, 1)
			assert.Equal(t, "error", counts[0]["result"])
			assert.NotContains(t, counts[0], "creator")
		})
	}
}

func TestAnOverLongAttributeLogsTheRequest(t *testing.T) {
	id := uuid.New()
	k := newCountingKAS(t, counted())
	lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(id, creatorValue+strings.Repeat("0", 256)), "p", "kao"))
	assertNames(t, lines, true, id)
	assert.Contains(t, lines, id.String())
	assert.Contains(t, lines, "AUDIT")
	assert.Empty(t, counts)
}

func TestTheFloorCountsAccountsNotSubjects(t *testing.T) {
	id := uuid.New()
	for name, tc := range map[string]struct {
		account func(int) string
		named   bool
	}{
		"one account":  {func(int) string { return "account" }, false},
		"six accounts": {func(n int) string { return fmt.Sprintf("account-%d", n) }, true},
		"no account":   {func(int) string { return "" }, true},
	} {
		t.Run(name, func(t *testing.T) {
			k := newCountingKAS(t, counted())
			srt := signedRequest(t, k.request(t, catalogPolicyBody(id, creatorValue), "p", "kao"))
			for n := range 6 {
				k.sub, k.account = fmt.Sprintf("sub-%d", n), tc.account(n)
				k.send(t, srt)
			}
			k.buf.Reset()
			k.counts.Flush()
			assert.Equal(t, tc.named, strings.Contains(k.buf.String(), creatorValue))
			assert.Contains(t, k.buf.String(), `"count":6`)
		})
	}
}

func TestRefusedOpeningsAreLoggedOnlyWhenAsked(t *testing.T) {
	id := uuid.New()
	cfg := counted()
	cfg.LogRefusals = true
	k := newCountingKAS(t, cfg)
	req := func() *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
		return k.request(t, catalogPolicyBody(id, creatorValue), "p", "kao")
	}

	lines, counts := k.rewrap(t, req())
	assertNames(t, lines, false, id)
	require.Len(t, counts, 1)

	k.authz.permit = permitNone
	lines, counts = k.rewrap(t, req())
	assertNames(t, lines, true, id)
	assert.Contains(t, lines, id.String())
	require.Len(t, counts, 1)
	assert.Equal(t, "refused", counts[0]["result"])
}

func TestWithTheSettingOffAnOpeningIsLogged(t *testing.T) {
	id := uuid.New()
	k := newCountingKAS(t, audit.CatalogReadsConfig{})
	lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(id, creatorValue), "p", "kao"))
	assertNames(t, lines, true, id)
	assert.Empty(t, counts)
}

func TestTheMissingDPoPKeyIsNoLongerNoted(t *testing.T) {
	k := newCountingKAS(t, audit.CatalogReadsConfig{})
	lines, _ := k.rewrap(t, k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p", "kao"))
	for _, l := range strings.Split(lines, "\n") {
		if strings.Contains(l, "no DPoP key provided") {
			assert.Contains(t, l, `"level":"DEBUG"`)
		}
	}
	assert.Contains(t, lines, "no DPoP key provided")
}

func TestAFailedBatchIsOneError(t *testing.T) {
	k := newCountingKAS(t, counted())
	k.authz.err = errors.New("no answer")
	_, counts := k.rewrap(
		t, k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p1", "kao-1"),
		k.request(t, catalogPolicyBody(uuid.New(), campaignOne), "p2", "kao-2"),
	)
	require.Len(t, counts, 1)
	assert.Equal(t, "error", counts[0]["result"])
	assert.InDelta(t, 1, counts[0]["count"], 0)
}

func TestAFailedDecisionKeepsTheCallerOfABadKey(t *testing.T) {
	k := newCountingKAS(t, counted())
	k.authz.err = errors.New("no answer")
	broken := k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p-2", "kao-2")
	broken.GetKeyAccessObjects()[0].GetKeyAccessObject().WrappedKey = []byte("broken")
	lines, _ := k.rewrap(t, k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p-1", "kao-1"), broken)
	assertCallerOnly(t, lines)
}

func TestAReadBeforeTheTakedownListLoadedIsAnError(t *testing.T) {
	k := newCountingKAS(t, counted())
	k.takedowns = NewTakedownList(&fakeTakedownStore{}, TakedownsConfig{Table: "t"}, k.Logger)
	lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p", "kao"))
	assertNames(t, lines, false)
	assert.NotContains(t, lines, "AUDIT", "the caller is not at fault")
	require.Len(t, counts, 1)
	assert.Equal(t, "error", counts[0]["result"])
	assert.NotContains(t, counts[0], "reason")
}

func TestATakedownWritesNoLineBesideAFailedKey(t *testing.T) {
	down := uuid.New()
	k := newCountingKAS(t, counted())
	withLoadedTakedowns(t, k.Provider, down.String())
	broken := k.request(t, catalogPolicyBody(uuid.New(), creatorValue), "p2", "kao-2")
	broken.GetKeyAccessObjects()[0].GetKeyAccessObject().WrappedKey = []byte("broken")
	lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(down, creatorValue), "p1", "kao-1"), broken)
	assertCallerOnly(t, lines, down)
	assert.NotContains(t, lines, "refused")
	assert.Len(t, counts, 2)
}

// A request logged in full keeps the line for a taken-down policy.
func TestATakedownOfALoggedRequestKeepsItsWarning(t *testing.T) {
	down := uuid.New()
	k := newCountingKAS(t, audit.CatalogReadsConfig{})
	withLoadedTakedowns(t, k.Provider, down.String())
	lines, _ := k.rewrap(t, k.request(t, catalogPolicyBody(down, creatorValue), "p", "kao"))
	i := strings.Index(lines, `"msg":"rewrap refused for policy"`)
	require.Positive(t, i, lines)
	line, _, _ := strings.Cut(lines[i:], "\n")
	assert.Contains(t, line, down.String())
}

// With refusals logged, the decision line of a partly refused question lists
// only what was refused.
func TestAPartlyRefusedQuestionLogsOnlyItsRefusals(t *testing.T) {
	const notHeld = "https://patreon.arkavo.com/attr/campaign/value/1234567999"
	for _, counts := range []bool{true, false} {
		cfg := audit.CatalogReadsConfig{}
		if counts {
			cfg = counted()
			cfg.LogRefusals = true
		}
		k := newCountingKAS(t, cfg)
		k.withRealDecisions(t)
		lines, _ := k.rewrap(
			t, k.request(t, catalogPolicyBody(uuid.New(), campaignOne), "p-1", "kao-1"),
			k.request(t, catalogPolicyBody(uuid.New(), notHeld), "p-2", "kao-2"),
		)
		var results []bool
		for l := range strings.Lines(lines) {
			var line struct {
				Msg   string `json:"msg"`
				Audit struct {
					EventMetaData struct {
						ResourceDecisions []struct {
							Passed bool `json:"passed"`
						} `json:"resource_decisions"`
					} `json:"eventMetaData"`
				} `json:"audit"`
			}
			if json.Unmarshal([]byte(l), &line) != nil || line.Msg != "decision" {
				continue
			}
			for _, d := range line.Audit.EventMetaData.ResourceDecisions {
				results = append(results, d.Passed)
			}
		}
		if counts {
			assert.Equal(t, []bool{false}, results)
		} else {
			assert.ElementsMatch(t, []bool{true, false}, results)
		}
	}
}

// viewerERS answers for viewer, who holds campaignOne.
type viewerERS struct {
	sdkconnect.EntityResolutionServiceClientV2
}

func (viewerERS) CreateEntityChainsFromTokens(context.Context, *ersV2.CreateEntityChainsFromTokensRequest) (*ersV2.CreateEntityChainsFromTokensResponse, error) {
	return &ersV2.CreateEntityChainsFromTokensResponse{EntityChains: []*entity.EntityChain{{
		EphemeralId: "rewrap-token", Entities: []*entity.Entity{{EphemeralId: viewer, Category: entity.Entity_CATEGORY_SUBJECT}},
	}}}, nil
}

func (viewerERS) ResolveEntities(context.Context, *ersV2.ResolveEntitiesRequest) (*ersV2.ResolveEntitiesResponse, error) {
	return &ersV2.ResolveEntitiesResponse{EntityRepresentations: []*ersV2.EntityRepresentation{{
		OriginalId:         viewer,
		DirectEntitlements: []*ersV2.DirectEntitlement{{AttributeValueFqn: campaignOne, Actions: []string{"read"}}},
	}}}, nil
}

// withRealDecisions answers k's questions with the authorization service, called
// through the in-process server as in the platform.
func (k *countingKAS) withRealDecisions(t *testing.T) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte(`
namespaces:
  - name: patreon.arkavo.com
attributes:
  - namespace: patreon.arkavo.com
    name: campaign
    rule: anyOf
    values: []
`), 0o600))
	s, err := server.NewOpenTDFServer(server.Config{
		WellKnownConfigRegister: func(string, any) error { return nil },
	}, k.Logger, &cache.Manager{})
	require.NoError(t, err)
	authz := authorizationV2.NewRegistration()
	service, _ := authz.RegisterFunc(serviceregistry.RegistrationParams{
		Config: config.ServiceConfig{"policy_file": path, "allow_direct_entitlements": true},
		Logger: k.Logger.With("namespace", "authorization"),
		OTDF:   s,
		SDK:    &otdf.SDK{EntityResolutionV2: viewerERS{}},
		Tracer: noop.NewTracerProvider().Tracer(""),
	})
	// What the authentication interceptor, off here, adds.
	signedIn := connect.UnaryInterceptorFunc(func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			return next(metadata.NewIncomingContext(ctx, metadata.Pairs(ctxAuth.ClientIDKey, viewer)), req)
		}
	})
	route, handler := authz.ConnectRPCFunc(service, append(slices.Clone(s.ConnectRPCInProcess.Interceptors), connect.WithInterceptors(signedIn))...)
	s.ConnectRPCInProcess.Mux.Handle(route, handler)
	conn := s.ConnectRPCInProcess.Conn()
	k.SDK = &otdf.SDK{AuthorizationV2: sdkconnect.NewAuthorizationServiceClientV2ConnectWrapper(conn.Client, conn.Endpoint, conn.Options...)}
}

func TestAFailedKeyBesideARealDecisionNamesOnlyTheCaller(t *testing.T) {
	const notHeld = "https://patreon.arkavo.com/attr/campaign/value/1234567999"
	for name, tc := range map[string]struct {
		value, result string
		refusals      bool
	}{
		"allowed":                       {campaignOne, "allowed", false},
		"refused":                       {notHeld, "refused", false},
		"allowed, with refusals logged": {campaignOne, "allowed", true},
		"refused, with refusals logged": {notHeld, "refused", true},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := counted()
			cfg.LogRefusals = tc.refusals
			k := newCountingKAS(t, cfg)
			k.withRealDecisions(t)
			good, bad := uuid.New(), uuid.New()
			broken := k.request(t, catalogPolicyBody(bad, creatorValue), "p-2", "kao-2")
			broken.GetKeyAccessObjects()[0].GetKeyAccessObject().WrappedKey = []byte("broken")
			lines, counts := k.rewrap(t, k.request(t, catalogPolicyBody(good, tc.value), "p-1", "kao-1"), broken)

			got := map[any]bool{}
			for _, c := range counts {
				got[c["result"]] = true
			}
			assert.Equal(t, map[any]bool{tc.result: true, "error": true}, got)
			if tc.refusals && tc.result == "refused" {
				assert.Contains(t, lines, `"msg":"decision"`, "the refused question, in full")
				assert.Contains(t, lines, good.String())
				return
			}
			assertCallerOnly(t, lines, good, bad)
			assert.NotContains(t, lines, "request-id")
			assert.NotContains(t, lines, "requestID")
		})
	}
}
