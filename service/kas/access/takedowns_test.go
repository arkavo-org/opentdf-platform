package access

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb"
	"github.com/aws/aws-sdk-go-v2/service/dynamodb/types"
	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwt"
	"github.com/opentdf/platform/lib/ocrypto"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// fakeTakedownStore returns ids, or err when set.
type fakeTakedownStore struct {
	mu    sync.Mutex
	ids   []string
	items []Takedown
	err   error
	scans atomic.Int32
}

func (f *fakeTakedownStore) ScanActive(context.Context) ([]Takedown, error) {
	f.scans.Add(1)
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.err != nil {
		return nil, f.err
	}
	items := append([]Takedown(nil), f.items...)
	for _, id := range f.ids {
		items = append(items, Takedown{PolicyUUID: id})
	}
	return items, nil
}

func (f *fakeTakedownStore) set(ids []string, err error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.ids, f.err = ids, err
}

// fakeClock is a settable clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// checkErr is the error half of TakedownList.Check.
func checkErr(list *TakedownList, policyUUID string) error {
	_, err := list.Check(policyUUID, nil)
	return err
}

// takedownKAS is releasingProvider alone.
func takedownKAS(t *testing.T) *Provider {
	t.Helper()
	p, _ := takedownKASAudited(t)
	return p
}

// takedownKASAudited is takedownKAS with its log buffer, which holds the
// audit records.
func takedownKASAudited(t *testing.T) (*Provider, *bytes.Buffer) {
	t.Helper()
	p, _, buf := releasingProvider(t)
	return p, buf
}

// withLoadedTakedowns turns takedowns on for p with ids already loaded.
func withLoadedTakedowns(t *testing.T, p *Provider, ids ...string) {
	t.Helper()
	store := &fakeTakedownStore{ids: ids}
	p.takedowns = NewTakedownList(store, TakedownsConfig{Table: "t"}, p.Logger)
	require.NoError(t, p.takedowns.Refresh(t.Context()))
}

// policyJSONBody is a base64 policy body from literal JSON.
func policyJSONBody(raw string) []byte {
	return []byte(base64.StdEncoding.EncodeToString([]byte(raw)))
}

func ordinaryPolicy(id uuid.UUID) []byte {
	pol := fauxPolicy()
	pol.UUID = id
	data, _ := json.Marshal(pol)
	return []byte(base64.StdEncoding.EncodeToString(data))
}

func componentsPolicy(id uuid.UUID, components string) []byte {
	return policyJSONBody(`{"uuid":"` + id.String() + `","body":{"dataAttributes":[{"attribute":"https://example.com/attr/A/value/1"}],"dissem":[]},"arkavo:components":` + components + `}`)
}

func assertReleased(t *testing.T, results policyKAOResults, policyID string, wantKAOs int) {
	t.Helper()
	require.Len(t, results[policyID], wantKAOs, policyID)
	for id, r := range results[policyID] {
		require.NoError(t, r.Error, id)
		assert.NotEmpty(t, r.Encapped, id)
	}
}

func assertRefused(t *testing.T, results policyKAOResults, policyID string, wantKAOs int, code connect.Code, word string) {
	t.Helper()
	require.Len(t, results[policyID], wantKAOs, policyID)
	for id, r := range results[policyID] {
		require.Error(t, r.Error, id)
		assert.Equal(t, code, connect.CodeOf(r.Error), id)
		assert.Contains(t, r.Error.Error(), word, id)
		assert.Empty(t, r.Encapped, id)
	}
}

func TestTakedowns_V2SinglePolicy(t *testing.T) {
	down := uuid.New()
	t.Run("taken down", func(t *testing.T) {
		p := takedownKAS(t)
		withLoadedTakedowns(t, p, down.String())
		results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			requestWithBody(t, ordinaryPolicy(down), "p1", "kao-1", "kao-2"),
		})
		assertRefused(t, results, "p1", 2, connect.CodePermissionDenied, errWordContentRemoved)

		resp := &kaspb.RewrapResponse{}
		addResultsToResponse(resp, results)
		for _, r := range resp.GetResponses()[0].GetResults() {
			assert.Equal(t, kFailedStatus, r.GetStatus())
			assert.Equal(t, "permission_denied: request error\nrpc error: code = PermissionDenied desc = content_removed", r.GetError())
		}
	})
	t.Run("not taken down", func(t *testing.T) {
		p := takedownKAS(t)
		withLoadedTakedowns(t, p, down.String())
		results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			requestWithBody(t, ordinaryPolicy(uuid.New()), "p1", "kao-1"),
		})
		assertReleased(t, results, "p1", 1)
	})
}

// A recording takedown refuses only the object whose verified binding it
// lists: another recording under the same policy uuid keeps playing.
func TestTakedowns_RecordingScope(t *testing.T) {
	id := uuid.New()
	reported, other := ordinaryPolicy(id), sameUUIDPolicy(id)
	mac, err := generateHMACDigest(t.Context(), reported, []byte(plainKey), *logger.CreateTestLogger())
	require.NoError(t, err)
	p := takedownKAS(t)
	store := &fakeTakedownStore{items: []Takedown{{PolicyUUID: id.String(), Recording: true, Bindings: [][]byte{bytes.Repeat([]byte{1}, 32), mac}}}}
	p.takedowns = NewTakedownList(store, TakedownsConfig{Table: "t"}, p.Logger)
	require.NoError(t, p.takedowns.Refresh(t.Context()))
	raw := func(mac []byte) string { return base64.StdEncoding.EncodeToString(mac) }
	for name, encode := range map[string]func([]byte) string{"hex": legacyHexBinding, "raw": raw} {
		t.Run(name, func(t *testing.T) {
			results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
				requestWithBinding(t, reported, "p-reported", encode, "kao-1"),
				requestWithBinding(t, other, "p-other", encode, "kao-2"),
			})
			assertRefused(t, results, "p-reported", 1, connect.CodePermissionDenied, errWordContentRemoved)
			assertReleased(t, results, "p-other", 1)
		})
	}
}

// sameUUIDPolicy is another policy with id: same uuid, other content.
func sameUUIDPolicy(id uuid.UUID) []byte {
	return policyJSONBody(`{"uuid":"` + id.String() + `","body":{"dataAttributes":[{"attribute":"https://example.com/attr/A/value/1"}],"dissem":[]}}`)
}

func TestTakedowns_V2MixedBulk(t *testing.T) {
	down := uuid.New()
	p := takedownKAS(t)
	withLoadedTakedowns(t, p, down.String())
	results := rewrapAudited(t, p, "user-2", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, ordinaryPolicy(down), "p-down", "kao-d1", "kao-d2"),
		requestWithBody(t, ordinaryPolicy(uuid.New()), "p-ok", "kao-o1", "kao-o2"),
	})
	assertRefused(t, results, "p-down", 2, connect.CodePermissionDenied, errWordContentRemoved)
	assertReleased(t, results, "p-ok", 2)
}

func TestTakedowns_UppercasePolicyUUID(t *testing.T) {
	down := uuid.New()
	p := takedownKAS(t)
	withLoadedTakedowns(t, p, down.String())
	upper := strings.ToUpper(down.String())
	body := policyJSONBody(`{"uuid":"` + upper + `","body":{"dataAttributes":[{"attribute":"https://example.com/attr/A/value/1"}],"dissem":null}}`)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, body, "p1", "kao-1"),
	})
	assertRefused(t, results, "p1", 1, connect.CodePermissionDenied, errWordContentRemoved)
}

func TestTakedowns_FailClosedUntilFirstLoad(t *testing.T) {
	p := takedownKAS(t)
	store := &fakeTakedownStore{err: errors.New("no route to table")}
	p.takedowns = NewTakedownList(store, TakedownsConfig{Table: "t"}, p.Logger)
	require.Error(t, p.takedowns.Refresh(t.Context()))

	reqs := func() []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
		return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			requestWithBody(t, ordinaryPolicy(uuid.New()), "p1", "kao-1", "kao-2"),
			releasableRequest(t, "p2", "kao-3"),
		}
	}
	results := rewrapAudited(t, p, "user-1", reqs())
	assertRefused(t, results, "p1", 2, connect.CodeUnavailable, errWordTakedownsUnavailable)
	assertRefused(t, results, "p2", 1, connect.CodeUnavailable, errWordTakedownsUnavailable)

	store.set(nil, nil)
	require.NoError(t, p.takedowns.Refresh(t.Context()))
	results = rewrapAudited(t, p, "user-1", reqs())
	assertReleased(t, results, "p1", 2)
	assertReleased(t, results, "p2", 1)
}

func TestTakedowns_RefreshFailureKeepsLastListAndAlarms(t *testing.T) {
	log, buf := newBufferLogger()
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	a, b := uuid.New().String(), uuid.New().String()
	store := &fakeTakedownStore{ids: []string{a, b}}
	list := newTakedownList(store, TakedownsConfig{Table: "t", StaleAlarm: 300 * time.Second}, log, clock.now)
	require.NoError(t, list.Refresh(t.Context()))

	// b is lifted, but the next refresh fails: the last list stays.
	store.set([]string{a}, errors.New("throttled"))
	clock.advance(30 * time.Second)
	require.Error(t, list.Refresh(t.Context()))
	require.Error(t, checkErr(list, a))
	require.Error(t, checkErr(list, b), "a lifted takedown stays until a refresh succeeds")
	assert.Contains(t, buf.String(), takedownRefreshFailedMessage)
	assert.NotContains(t, buf.String(), takedownStaleMessage, "not stale yet")

	clock.advance(300 * time.Second)
	require.Error(t, list.Refresh(t.Context()))
	assert.Contains(t, buf.String(), takedownStaleMessage)
	assert.Contains(t, buf.String(), `"level":"ERROR"`)

	store.set([]string{a}, nil)
	require.NoError(t, list.Refresh(t.Context()))
	require.Error(t, checkErr(list, a))
	require.NoError(t, checkErr(list, b), "a successful refresh removes the lifted takedown")
}

func TestTakedowns_StaleAlarmBeforeFirstLoad(t *testing.T) {
	log, buf := newBufferLogger()
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	list := newTakedownList(&fakeTakedownStore{err: errors.New("down")}, TakedownsConfig{Table: "t", StaleAlarm: 10 * time.Second}, log, clock.now)
	require.Error(t, list.Refresh(t.Context()))
	assert.NotContains(t, buf.String(), takedownStaleMessage)
	clock.advance(11 * time.Second)
	require.Error(t, list.Refresh(t.Context()))
	assert.Contains(t, buf.String(), takedownStaleMessage)
}

func TestTakedowns_MalformedUUIDsSkipped(t *testing.T) {
	log, buf := newBufferLogger()
	good := uuid.New().String()
	store := &fakeTakedownStore{ids: []string{good, strings.ToUpper(uuid.New().String()), "not-a-uuid", ""}}
	list := NewTakedownList(store, TakedownsConfig{Table: "t"}, log)
	require.NoError(t, list.Refresh(t.Context()))
	require.Error(t, checkErr(list, good))
	assert.Equal(t, 1, strings.Count(buf.String(), "malformed policy uuids"), "logged once per refresh")
	assert.Contains(t, buf.String(), `"skipped":3`)
}

// An item read as covering more than its writer may have meant is an error in
// the log on every load, and still refuses.
func TestTakedowns_UnreadableScopeIsLoud(t *testing.T) {
	log, buf := newBufferLogger()
	bad, plain := uuid.NewString(), uuid.NewString()
	it := item(bad)
	it["scope"] = &types.AttributeValueMemberS{Value: "recording"}
	it["policyBindings"] = &types.AttributeValueMemberL{Value: []types.AttributeValue{&types.AttributeValueMemberS{Value: "!"}}}
	page := &dynamodb.ScanOutput{Items: []map[string]types.AttributeValue{it, item(plain)}}
	scan := &recordingScan{pages: []*dynamodb.ScanOutput{page, page}}
	list := NewTakedownList(&dynamoTakedownStore{client: scan, table: "t"}, TakedownsConfig{Table: "t"}, log)
	for range 2 {
		require.NoError(t, list.Refresh(t.Context()))
	}
	require.Error(t, checkErr(list, bad))
	require.Error(t, checkErr(list, plain))
	assert.Equal(t, 2, strings.Count(buf.String(), takedownUnreadableMessage))
	assert.Contains(t, buf.String(), `"level":"ERROR"`)
	assert.Contains(t, buf.String(), bad)
	assert.NotContains(t, buf.String(), plain)
}

func TestTakedowns_StartAndStop(t *testing.T) {
	log, _ := newBufferLogger()
	store := &fakeTakedownStore{ids: []string{uuid.New().String()}}
	list := NewTakedownList(store, TakedownsConfig{Table: "t", Refresh: time.Second}, log)
	assert.False(t, list.Loaded())
	list.Start(t.Context())
	require.Eventually(t, list.Loaded, 5*time.Second, 10*time.Millisecond)
	done := make(chan struct{})
	go func() { list.Stop(); close(done) }()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Stop did not return")
	}
	list.Stop() // idempotent
	n := store.scans.Load()
	time.Sleep(1200 * time.Millisecond)
	assert.Equal(t, n, store.scans.Load(), "no refresh after Stop")
}

// blockingTakedownStore holds every scan until its context ends.
type blockingTakedownStore struct{ started chan struct{} }

func (b *blockingTakedownStore) ScanActive(ctx context.Context) ([]Takedown, error) {
	select {
	case b.started <- struct{}{}:
	default:
	}
	<-ctx.Done()
	return nil, ctx.Err()
}

func TestTakedowns_StopDuringScanLogsNoFailure(t *testing.T) {
	log, buf := newBufferLogger()
	store := &blockingTakedownStore{started: make(chan struct{}, 1)}
	list := NewTakedownList(store, TakedownsConfig{Table: "t", Refresh: time.Second, StaleAlarm: time.Nanosecond}, log)
	list.Start(t.Context())
	select {
	case <-store.started:
	case <-time.After(5 * time.Second):
		t.Fatal("scan did not start")
	}
	list.Stop()
	assert.NotContains(t, buf.String(), takedownRefreshFailedMessage)
	assert.NotContains(t, buf.String(), takedownStaleMessage)
}

func TestTakedowns_OffCreatesNothing(t *testing.T) {
	var built atomic.Int32
	orig := newTakedownStore
	newTakedownStore = func(context.Context, TakedownsConfig) (TakedownStore, error) {
		built.Add(1)
		return &fakeTakedownStore{}, nil
	}
	t.Cleanup(func() { newTakedownStore = orig })

	p := takedownKAS(t)
	list, err := p.StartTakedowns(t.Context(), TakedownsConfig{})
	require.ErrorIs(t, err, errTakedownsOff)
	assert.Nil(t, list)
	assert.Nil(t, p.takedowns)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, ordinaryPolicy(uuid.New()), "p1", "kao-1"),
	})
	assertReleased(t, results, "p1", 1)
	assert.Equal(t, int32(0), built.Load(), "no AWS client is created when takedowns are off")
}

func TestTakedowns_OnBuildsStoreInBackground(t *testing.T) {
	var built atomic.Int32
	down := uuid.New()
	orig := newTakedownStore
	newTakedownStore = func(context.Context, TakedownsConfig) (TakedownStore, error) {
		if built.Add(1) == 1 {
			return nil, errors.New("no credentials yet")
		}
		return &fakeTakedownStore{ids: []string{down.String()}}, nil
	}
	t.Cleanup(func() { newTakedownStore = orig })

	p := takedownKAS(t)
	list, err := p.StartTakedowns(t.Context(), TakedownsConfig{Table: "t", Refresh: time.Second})
	require.NoError(t, err)
	t.Cleanup(list.Stop)
	require.Eventually(t, list.Loaded, 15*time.Second, 20*time.Millisecond, "a failed store build is retried")
	require.Error(t, checkErr(p.takedowns, down.String()))
}

// v1SRT is the legacy single-object request for req's one KAO, as a signed
// request token.
func v1SRT(t *testing.T, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) string {
	t.Helper()
	kao := req.GetKeyAccessObjects()[0].GetKeyAccessObject()
	body, err := json.Marshal(RequestBody{
		KeyAccess: KeyAccess{
			Type:          kao.GetKeyType(),
			KID:           kao.GetKid(),
			Protocol:      "kas",
			WrappedKey:    kao.GetWrappedKey(),
			PolicyBinding: map[string]any{"alg": "HS256", "hash": kao.GetPolicyBinding().GetHash()},
		},
		Policy:          req.GetPolicy().GetBody(),
		ClientPublicKey: rsaPublic,
	})
	require.NoError(t, err)
	tok := jwt.New()
	require.NoError(t, tok.Set("requestBody", string(body)))
	s, err := jwt.Sign(tok, jwt.WithKey(jwa.RS256, entityPrivateKey(t)))
	require.NoError(t, err)
	return string(s)
}

// rewrapV1 runs the full Rewrap handler for a legacy request.
func rewrapV1(t *testing.T, p *Provider, srt string) (*connect.Response[kaspb.RewrapResponse], error) {
	t.Helper()
	bearer := jwt.New()
	require.NoError(t, bearer.Set(jwt.SubjectKey, "user-1"))
	ctx := ctxAuth.ContextWithAuthNInfo(t.Context(), nil, bearer, "raw-bearer")
	var resp *connect.Response[kaspb.RewrapResponse]
	var rewrapErr error
	next := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		resp, rewrapErr = p.Rewrap(ctx, connect.NewRequest(&kaspb.RewrapRequest{SignedRequestToken: srt}))
		return connect.NewResponse(&kaspb.RewrapResponse{}), nil
	}
	_, _ = audit.ContextServerInterceptor(p.Logger.Logger)(next)(ctx, connect.NewRequest(&kaspb.RewrapRequest{}))
	return resp, rewrapErr
}

func TestTakedowns_V1(t *testing.T) {
	down := uuid.New()
	p := takedownKAS(t)
	withLoadedTakedowns(t, p, down.String())

	_, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, ordinaryPolicy(down), "x", "kao-0")))
	require.Error(t, err)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	assert.Contains(t, err.Error(), errWordContentRemoved)

	resp, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, ordinaryPolicy(uuid.New()), "x", "kao-0")))
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Msg.GetEntityWrappedKey()) //nolint:staticcheck // legacy field under test
}

func TestTakedowns_V1Unavailable(t *testing.T) {
	p := takedownKAS(t)
	p.takedowns = NewTakedownList(&fakeTakedownStore{}, TakedownsConfig{Table: "t"}, p.Logger)
	_, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, ordinaryPolicy(uuid.New()), "x", "kao-0")))
	require.Error(t, err)
	assert.Equal(t, connect.CodeUnavailable, connect.CodeOf(err))
	assert.Contains(t, err.Error(), errWordTakedownsUnavailable)
}

func TestLicensedPlaybackOnly_V2(t *testing.T) {
	for _, components := range []string{`["video","audio"]`, `[]`, `null`, `{}`} {
		t.Run(components, func(t *testing.T) {
			p := takedownKAS(t)
			results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
				requestWithBody(t, componentsPolicy(uuid.New(), components), "p1", "kao-1", "kao-2"),
			})
			assertRefused(t, results, "p1", 2, connect.CodePermissionDenied, errWordLicensedPlaybackOnly)
		})
	}
}

func TestLicensedPlaybackOnly_CaseInsensitiveMember(t *testing.T) {
	p := takedownKAS(t)
	body := policyJSONBody(`{"uuid":"` + uuid.NewString() + `","body":{"dataAttributes":null,"dissem":null},"Arkavo:Components":[]}`)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, body, "p1", "kao-1"),
	})
	assertRefused(t, results, "p1", 1, connect.CodePermissionDenied, errWordLicensedPlaybackOnly)
}

func TestLicensedPlaybackOnly_V1(t *testing.T) {
	p := takedownKAS(t)
	_, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, componentsPolicy(uuid.New(), `["video"]`), "x", "kao-0")))
	require.Error(t, err)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	assert.Contains(t, err.Error(), errWordLicensedPlaybackOnly)
}

func TestLicensedPlaybackOnly_OrdinaryPoliciesUntouched(t *testing.T) {
	p := takedownKAS(t)
	extended := policyJSONBody(`{"uuid":"` + uuid.NewString() + `","body":{"dataAttributes":[{"attribute":"https://example.com/attr/A/value/1"}],"dissem":[]},"example:extension":"value"}`)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, ordinaryPolicy(uuid.New()), "ordinary", "kao-1"),
		requestWithBody(t, extended, "extended", "kao-2"),
	})
	assertReleased(t, results, "ordinary", 1)
	assertReleased(t, results, "extended", 1)
}

func TestLicensedPlaybackOnly_MixedBulk(t *testing.T) {
	p := takedownKAS(t)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, componentsPolicy(uuid.New(), `["video"]`), "p-comp", "kao-c1", "kao-c2"),
		requestWithBody(t, ordinaryPolicy(uuid.New()), "p-ok", "kao-o1"),
	})
	assertRefused(t, results, "p-comp", 2, connect.CodePermissionDenied, errWordLicensedPlaybackOnly)
	assertReleased(t, results, "p-ok", 1)
}

func TestLicensedPlaybackOnly_RegardlessOfTakedowns(t *testing.T) {
	cases := map[string]func(t *testing.T, p *Provider){
		"takedowns off": func(*testing.T, *Provider) {},
		"list not loaded": func(_ *testing.T, p *Provider) {
			p.takedowns = NewTakedownList(&fakeTakedownStore{}, TakedownsConfig{Table: "t"}, p.Logger)
		},
		"list loaded": func(t *testing.T, p *Provider) { withLoadedTakedowns(t, p) },
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			p := takedownKAS(t)
			setup(t, p)
			results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
				requestWithBody(t, componentsPolicy(uuid.New(), `[]`), "p1", "kao-1"),
			})
			assertRefused(t, results, "p1", 1, connect.CodePermissionDenied, errWordLicensedPlaybackOnly)
		})
	}
}

// recordingScan is a DynamoDB Scan that serves pages and records requests.
type recordingScan struct {
	pages  []*dynamodb.ScanOutput
	failAt int // 1-based page that fails; 0 for none
	inputs []*dynamodb.ScanInput
}

func (r *recordingScan) Scan(_ context.Context, in *dynamodb.ScanInput, _ ...func(*dynamodb.Options)) (*dynamodb.ScanOutput, error) {
	r.inputs = append(r.inputs, in)
	n := len(r.inputs)
	if n == r.failAt {
		return nil, errors.New("page failed")
	}
	return r.pages[n-1], nil
}

func item(id string) map[string]types.AttributeValue {
	return map[string]types.AttributeValue{
		takedownKeyAttr:   &types.AttributeValueMemberS{Value: id},
		takedownStateAttr: &types.AttributeValueMemberS{Value: "active"},
	}
}

func TestDynamoTakedownStore_ScanRequest(t *testing.T) {
	a, b := uuid.NewString(), uuid.NewString()
	lastKey := map[string]types.AttributeValue{takedownKeyAttr: &types.AttributeValueMemberS{Value: a}}
	scan := &recordingScan{pages: []*dynamodb.ScanOutput{
		{Items: []map[string]types.AttributeValue{item(a)}, LastEvaluatedKey: lastKey},
		{Items: []map[string]types.AttributeValue{item(b), {takedownKeyAttr: &types.AttributeValueMemberN{Value: "1"}}}},
	}}
	store := &dynamoTakedownStore{client: scan, table: "prod-moderation-takedowns"}
	ids, err := store.ScanActive(t.Context())
	require.NoError(t, err)
	assert.Equal(t, []Takedown{{PolicyUUID: a}, {PolicyUUID: b}, {}}, ids)

	require.Len(t, scan.inputs, 2)
	for i, in := range scan.inputs {
		assert.Equal(t, "prod-moderation-takedowns", aws.ToString(in.TableName))
		assert.Equal(t, types.SelectSpecificAttributes, in.Select)
		assert.Equal(t, "policyUuid, #st, #sc, policyBindings", aws.ToString(in.ProjectionExpression))
		assert.Equal(t, "#st = :st", aws.ToString(in.FilterExpression))
		assert.Equal(t, map[string]string{"#st": "state", "#sc": "scope"}, in.ExpressionAttributeNames)
		require.Len(t, in.ExpressionAttributeValues, 1)
		st, ok := in.ExpressionAttributeValues[":st"].(*types.AttributeValueMemberS)
		require.True(t, ok)
		assert.Equal(t, "active", st.Value)
		assert.Nil(t, in.IndexName)
		assert.Nil(t, in.Limit)
		if i == 0 {
			assert.Nil(t, in.ExclusiveStartKey)
		} else {
			assert.Equal(t, lastKey, in.ExclusiveStartKey)
		}
	}
}

// A recording takedown is read only when every binding is well formed; any
// doubt covers the whole uuid.
func TestDynamoTakedownStore_RecordingScope(t *testing.T) {
	good := bytes.Repeat([]byte{7}, 32)
	str := func(s string) types.AttributeValue { return &types.AttributeValueMemberS{Value: s} }
	list := func(v ...types.AttributeValue) types.AttributeValue { return &types.AttributeValueMemberL{Value: v} }
	b64 := base64.StdEncoding.EncodeToString
	for name, tc := range map[string]struct {
		scope, bindings types.AttributeValue
		recording       bool
	}{
		"recording":        {str("recording"), list(str(b64(good))), true},
		"no scope":         {nil, list(str(b64(good))), false},
		"all":              {str("all"), list(str(b64(good))), false},
		"unknown scope":    {str("Recording"), list(str(b64(good))), false},
		"no bindings":      {str("recording"), nil, false},
		"empty bindings":   {str("recording"), list(), false},
		"one malformed":    {str("recording"), list(str(b64(good)), str("!")), false},
		"one short":        {str("recording"), list(str(b64(good)), str(b64(good[:31]))), false},
		"one not a string": {str("recording"), list(str(b64(good)), &types.AttributeValueMemberN{Value: "1"}), false},
	} {
		t.Run(name, func(t *testing.T) {
			id := uuid.NewString()
			it := item(id)
			if tc.scope != nil {
				it["scope"] = tc.scope
			}
			if tc.bindings != nil {
				it["policyBindings"] = tc.bindings
			}
			got := takedownFromItem(it)
			assert.Equal(t, id, got.PolicyUUID)
			assert.Equal(t, tc.recording, got.Recording)
			assert.Equal(t, !tc.recording && name != "no scope" && name != "all", got.Unreadable)
			assert.True(t, got.covers(good))
			assert.Equal(t, !tc.recording, got.covers(bytes.Repeat([]byte{8}, 32)))
		})
	}
}

func TestDynamoTakedownStore_PageErrorFailsWholeScan(t *testing.T) {
	scan := &recordingScan{
		pages: []*dynamodb.ScanOutput{
			{Items: []map[string]types.AttributeValue{item(uuid.NewString())}, LastEvaluatedKey: item(uuid.NewString())},
		},
		failAt: 2,
	}
	ids, err := (&dynamoTakedownStore{client: scan, table: "t"}).ScanActive(t.Context())
	require.Error(t, err)
	assert.Nil(t, ids)
}

func TestDecodeKASConfig_Takedowns(t *testing.T) {
	t.Run("full block", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "    takedowns:\n      table: prod-moderation-takedowns\n      region: us-east-1\n      refresh: 30s\n      stale_alarm: 300s\n")
		require.NoError(t, err)
		assert.Equal(t, TakedownsConfig{Table: "prod-moderation-takedowns", Region: "us-east-1", Refresh: 30 * time.Second, StaleAlarm: 300 * time.Second}, cfg.Takedowns)
		assert.True(t, cfg.Takedowns.Enabled())
	})
	t.Run("absent is off with defaults", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "")
		require.NoError(t, err)
		assert.False(t, cfg.Takedowns.Enabled())
		assert.Equal(t, DefaultTakedownRefresh, cfg.Takedowns.RefreshInterval())
		assert.Equal(t, DefaultTakedownStaleAlarm, cfg.Takedowns.StaleAlarmAfter())
	})
	t.Run("table only uses defaults", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "    takedowns:\n      table: t\n")
		require.NoError(t, err)
		assert.Equal(t, 30*time.Second, cfg.Takedowns.RefreshInterval())
		assert.Equal(t, 300*time.Second, cfg.Takedowns.StaleAlarmAfter())
	})
	for name, block := range map[string]string{
		"refresh under 1s":        "      refresh: 500ms\n",
		"negative refresh":        "      refresh: -5s\n",
		"negative stale alarm":    "      stale_alarm: -1s\n",
		"unparseable refresh":     "      refresh: soon\n",
		"table with spaces":       "      table: \" t \"\n",
		"unparseable stale alarm": "      stale_alarm: later\n",
		"stale alarm under 1s":    "      stale_alarm: 300\n",
	} {
		t.Run(name, func(t *testing.T) {
			_, err := kasConfigFrom(t, "    takedowns:\n"+block)
			require.Error(t, err)
		})
	}
	t.Run("1s refresh is accepted", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "    takedowns:\n      table: t\n      refresh: 1s\n")
		require.NoError(t, err)
		assert.Equal(t, time.Second, cfg.Takedowns.RefreshInterval())
	})
}

// rewrapAuditRecords returns the rewrap audit records in buf.
func rewrapAuditRecords(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		if line == "" {
			continue
		}
		var rec map[string]any
		require.NoError(t, json.Unmarshal([]byte(line), &rec))
		if rec["msg"] != string(audit.VerbRewrap) {
			continue
		}
		a, ok := rec["audit"].(map[string]any)
		require.True(t, ok)
		out = append(out, a)
	}
	return out
}

// auditFields is a rewrap audit record's result, object id and metadata.
func auditFields(t *testing.T, rec map[string]any) (string, string, map[string]any) {
	t.Helper()
	action, ok := rec["action"].(map[string]any)
	require.True(t, ok)
	object, ok := rec["object"].(map[string]any)
	require.True(t, ok)
	meta, ok := rec["eventMetaData"].(map[string]any)
	require.True(t, ok)
	result, _ := action["result"].(string)
	id, _ := object["id"].(string)
	return result, id, meta
}

func TestRefusalsAreAudited(t *testing.T) {
	down, released := uuid.New(), uuid.New()
	for _, tc := range []struct {
		name   string
		setup  func(t *testing.T, p *Provider)
		policy uuid.UUID
		body   []byte
		reason string
	}{
		{"content_removed", func(t *testing.T, p *Provider) { withLoadedTakedowns(t, p, down.String()) }, down, ordinaryPolicy(down), errWordContentRemoved},
		{"licensed_playback_only", func(*testing.T, *Provider) {}, down, componentsPolicy(down, "[]"), errWordLicensedPlaybackOnly},
		{"no_data_attributes", func(*testing.T, *Provider) {}, down, attributelessPolicies(down)["empty"], errWordNoDataAttributes},
		{"takedowns_unavailable", func(_ *testing.T, p *Provider) {
			p.takedowns = NewTakedownList(&fakeTakedownStore{}, TakedownsConfig{Table: "t"}, p.Logger)
		}, down, ordinaryPolicy(down), errWordTakedownsUnavailable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, buf := takedownKASAudited(t)
			tc.setup(t, p)
			refusedReq := requestWithBody(t, tc.body, "p-refused", "kao-r1", "kao-r2")
			reqs := []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{refusedReq}
			if tc.reason != errWordTakedownsUnavailable {
				reqs = append(reqs, requestWithBody(t, ordinaryPolicy(released), "p-released", "kao-ok"))
			}
			results := rewrapAudited(t, p, "user-1", reqs)
			assertRefused(t, results, "p-refused", 2, connect.CodeOf(results["p-refused"]["kao-r1"].Error), tc.reason)

			refusals := map[string]map[string]any{}
			successes := 0
			for _, rec := range rewrapAuditRecords(t, buf) {
				result, id, meta := auditFields(t, rec)
				switch result {
				case audit.ActionResultError.String():
					assert.Equal(t, tc.policy.String(), id, "the record names the policy uuid")
					kaoID, _ := meta["keyAccessObjectID"].(string)
					refusals[kaoID] = meta
				case audit.ActionResultSuccess.String():
					successes++
					assert.Equal(t, released.String(), id)
					assert.NotContains(t, meta, "reason")
					assert.NotContains(t, meta, "keyAccessObjectID")
				}
			}
			require.Len(t, refusals, 2, "one record per refused key access object")
			for i, kao := range refusedReq.GetKeyAccessObjects() {
				meta, ok := refusals[kao.GetKeyAccessObjectId()]
				require.True(t, ok, i)
				assert.Equal(t, tc.reason, meta["reason"])
				assert.Equal(t, kasTestKID, meta["keyID"])
				assert.Equal(t, "tdf3", meta["tdfFormat"])
				assert.Equal(t, kao.GetKeyAccessObject().GetPolicyBinding().GetHash(), meta["policyBinding"])
				assert.ElementsMatch(t, []string{"keyID", "policyBinding", "tdfFormat", "algorithm", "reason", "keyAccessObjectID"}, keys(meta),
					"no other fields, so no key material")
			}
			if tc.reason == errWordTakedownsUnavailable {
				assert.Equal(t, 0, successes)
			} else {
				assert.Equal(t, 1, successes, "a released object keeps its success record")
				assertReleased(t, results, "p-released", 1)
			}
		})
	}
}

func keys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// attributelessPolicies are policies with no data attributes, however written.
func attributelessPolicies(id uuid.UUID) map[string][]byte {
	out := map[string][]byte{}
	for name, body := range map[string]string{
		"empty":       `{"dataAttributes":[],"dissem":[]}`,
		"null":        `{"dataAttributes":null,"dissem":null}`,
		"missing":     `{"dissem":[]}`,
		"empty body":  `{}`,
		"with dissem": `{"dataAttributes":[],"dissem":["user-1"]}`,
	} {
		out[name] = policyJSONBody(`{"uuid":"` + id.String() + `","body":` + body + `}`)
	}
	out["no body"] = policyJSONBody(`{"uuid":"` + id.String() + `"}`)
	return out
}

// Nobody gets the key of a policy with no data attributes: there is nothing to
// decide about, so the authorization service isn't asked either.
func TestNoDataAttributes_V2(t *testing.T) {
	for name, body := range attributelessPolicies(uuid.New()) {
		for _, enforceDissem := range []bool{false, true} {
			t.Run(fmt.Sprint(name, ", enforce_dissem ", enforceDissem), func(t *testing.T) {
				p := takedownKAS(t)
				p.EnforceDissem = enforceDissem
				results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
					requestWithBody(t, body, "p1", "kao-1", "kao-2"),
				})
				assertRefused(t, results, "p1", 2, connect.CodePermissionDenied, errWordNoDataAttributes)
				for id, r := range results["p1"] {
					assert.False(t, r.TakenDown, id)
				}
				authz, ok := p.SDK.AuthorizationV2.(*permittingAuthz)
				require.True(t, ok)
				assert.Empty(t, authz.askedFQNs())

				// Clients read "PermissionDenied" as a final refusal, and tell this one
				// from "forbidden" by its word.
				resp := &kaspb.RewrapResponse{}
				addResultsToResponse(resp, results)
				for _, r := range resp.GetResponses()[0].GetResults() {
					assert.Equal(t, kFailedStatus, r.GetStatus())
					assert.Equal(t, "permission_denied: request error\nrpc error: code = PermissionDenied desc = no_data_attributes", r.GetError())
				}
			})
		}
	}
}

func TestNoDataAttributes_V1(t *testing.T) {
	p := takedownKAS(t)
	_, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, attributelessPolicies(uuid.New())["empty"], "x", "kao-0")))
	require.Error(t, err)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	assert.Contains(t, err.Error(), errWordNoDataAttributes)
}

func TestNoDataAttributes_MixedBulk(t *testing.T) {
	p := takedownKAS(t)
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, attributelessPolicies(uuid.New())["empty"], "p-none", "kao-n1", "kao-n2"),
		requestWithBody(t, ordinaryPolicy(uuid.New()), "p-ok", "kao-o1"),
	})
	assertRefused(t, results, "p-none", 2, connect.CodePermissionDenied, errWordNoDataAttributes)
	assertReleased(t, results, "p-ok", 1)
}

// It comes before the takedown list, loaded or not; a policy reserved for the
// licensed media key server keeps its own word.
func TestNoDataAttributes_BesideTheOtherRefusals(t *testing.T) {
	id := uuid.New()
	notLoaded := NewTakedownList(&fakeTakedownStore{}, TakedownsConfig{Table: "t"}, logger.CreateTestLogger())
	p := takedownKAS(t)
	p.takedowns = notLoaded
	request := func(body []byte) []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
		return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{requestWithBody(t, body, "p1", "kao-1")}
	}
	assertRefused(t, rewrapAudited(t, p, "user-1", request(attributelessPolicies(id)["empty"])), "p1", 1, connect.CodePermissionDenied, errWordNoDataAttributes)
	withLoadedTakedowns(t, p, id.String())
	assertRefused(t, rewrapAudited(t, p, "user-1", request(attributelessPolicies(id)["empty"])), "p1", 1, connect.CodePermissionDenied, errWordNoDataAttributes)
	assertRefused(t, rewrapAudited(t, p, "user-1", request(ordinaryPolicy(id))), "p1", 1, connect.CodePermissionDenied, errWordContentRemoved)
	reserved := policyJSONBody(`{"uuid":"` + id.String() + `","body":{"dataAttributes":[]},"arkavo:components":[]}`)
	assertRefused(t, rewrapAudited(t, p, "user-1", request(reserved)), "p1", 1, connect.CodePermissionDenied, errWordLicensedPlaybackOnly)
}

// The policy is read only once its binding is verified: a wrong one is answered
// as such, whatever the policy says.
func TestNoDataAttributes_WrongBinding(t *testing.T) {
	p := takedownKAS(t)
	body := attributelessPolicies(uuid.New())["empty"]
	wrong := func(mac []byte) string { return specBinding(flipped(mac)) }
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBinding(t, body, "p1", wrong, "kao-1"),
	})
	assertBadRequest(t, results, "p1", 1)
	assert.NotContains(t, results["p1"]["kao-1"].Error.Error(), errWordNoDataAttributes)
}

// The refusal and its audit reason are the same however the key is wrapped.
func TestNoDataAttributes_EveryKeyType(t *testing.T) {
	check := func(t *testing.T, p *Provider, req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) {
		t.Helper()
		log, buf := newAuditBufferLogger()
		p.Logger = log
		_, results := rewrapWithClientKey(t, p, rsaPublic, req)
		assertRefused(t, results, "policy", 1, connect.CodePermissionDenied, errWordNoDataAttributes)
		records := rewrapAuditRecords(t, buf)
		require.Len(t, records, 1)
		_, _, meta := auditFields(t, records[0])
		assert.Equal(t, errWordNoDataAttributes, meta["reason"])
	}
	t.Run("mlkem-wrapped", func(t *testing.T) {
		p, dk := newMLKEMProvider(t, true)
		check(t, p, mlkemRewrapRequestWith(t, noAttrPolicy(), dk.EncapsulationKey(), "mlkem1"))
	})
	t.Run("ec-wrapped", func(t *testing.T) {
		p, public := newECProvider(t)
		check(t, p, ecRewrapRequest(t, noAttrPolicy(), public))
	})
	t.Run("ec-wrapped with a data attribute is released", func(t *testing.T) {
		p, public := newECProvider(t)
		_, results := rewrapWithClientKey(t, p, rsaPublic, ecRewrapRequest(t, attrPolicy(), public))
		assertReleased(t, results, "policy", 1)
	})
}

// newECProvider is a KAS with one in-process P-256 key, "ec1", whose public
// key (PEM) it returns.
func newECProvider(t *testing.T) (*Provider, string) {
	t.Helper()
	pair, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	private, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	public, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "ec-private.pem"), filepath.Join(dir, "ec-public.pem")
	require.NoError(t, os.WriteFile(privatePath, []byte(private), 0o600))
	require.NoError(t, os.WriteFile(publicPath, []byte(public), 0o600))
	sc, err := security.NewStandardCrypto(security.StandardConfig{Keys: []security.KeyPairInfo{
		{Algorithm: security.AlgorithmECP256R1, KID: "ec1", Private: privatePath, Certificate: publicPath},
	}})
	require.NoError(t, err)
	svc := security.NewSecurityProviderAdapter(sc, []string{"ec1"}, nil)

	p := takedownKAS(t)
	d := trust.NewDelegatingKeyService(svc, p.Logger, nil)
	d.RegisterKeyManagerCtx(svc.Name(), func(context.Context, *trust.KeyManagerFactoryOptions) (trust.KeyManager, error) { return svc, nil })
	d.SetDefaultMode(svc.Name(), "", nil)
	p.KeyDelegator = d
	p.ECTDFEnabled = true
	return p, public
}

// ecRewrapRequest wraps a key to kasPublic under pol, as the SDK does.
func ecRewrapRequest(t *testing.T, pol *Policy, kasPublic string) *kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	t.Helper()
	pair, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	private, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	public, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	shared, err := ocrypto.ComputeECDHKey([]byte(private), []byte(kasPublic))
	require.NoError(t, err)
	session, err := ocrypto.CalculateHKDF(security.TDFSalt(), shared)
	require.NoError(t, err)
	gcm, err := ocrypto.NewAESGcm(session)
	require.NoError(t, err)
	wrapped, err := gcm.Encrypt([]byte(plainKey))
	require.NoError(t, err)

	req := requestWithBody(t, policyBytes(t, pol), "policy", "kao")
	kao := req.GetKeyAccessObjects()[0].GetKeyAccessObject()
	kao.KeyType, kao.Kid, kao.WrappedKey, kao.EphemeralPublicKey = "ec-wrapped", "ec1", wrapped, public
	return req
}

// failingAuthz is an authorization service that can't decide.
type failingAuthz struct {
	sdkconnect.AuthorizationServiceClientV2
}

func (failingAuthz) GetDecision(context.Context, *authzV2.GetDecisionRequest) (*authzV2.GetDecisionResponse, error) {
	return nil, errors.New("no decision")
}

func (failingAuthz) GetDecisionMultiResource(context.Context, *authzV2.GetDecisionMultiResourceRequest) (*authzV2.GetDecisionMultiResourceResponse, error) {
	return nil, errors.New("no decision")
}

// When the decision fails as a whole, every key access object gets the same
// retryable error, final refusals too: clients (OpenTDFKit's bulk rewrap)
// retry a request only when all of it failed that way, and would read a mixed
// answer as final for the undecided ones.
func TestNoDataAttributes_FailedDecisionFailsTheWholeRequest(t *testing.T) {
	p := takedownKAS(t)
	p.SDK = &otdf.SDK{AuthorizationV2: failingAuthz{}}
	results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, attributelessPolicies(uuid.New())["empty"], "p-none", "kao-n1"),
		requestWithBody(t, ordinaryPolicy(uuid.New()), "p-undecided", "kao-u1"),
	})
	for _, id := range []string{"p-none", "p-undecided"} {
		assertRefused(t, results, id, 1, connect.CodeInternal, "could not perform access")
	}

	// Alone there is nothing to decide, so the refusal is answered as such.
	alone := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		requestWithBody(t, attributelessPolicies(uuid.New())["empty"], "p-none", "kao-n1"),
	})
	assertRefused(t, alone, "p-none", 1, connect.CodePermissionDenied, errWordNoDataAttributes)
}

// The decision step alone releases nothing without data attributes either.
func TestCanAccess_NoDataAttributes(t *testing.T) {
	for _, enforce := range []bool{false, true} {
		p, authz, _ := abacProvider(enforce)
		policies := []*Policy{noAttrPolicy(), dissemPolicy(false, listedDID), attrPolicy()}
		res, err := p.canAccess(t.Context(), &entity.Token{Jwt: "raw"}, policies, nil, listedDID)
		require.NoError(t, err)
		got := accessByPolicy(t, res)
		assert.Equal(t, map[*Policy]bool{policies[0]: false, policies[1]: false, policies[2]: true}, got)
		assert.Len(t, authz.askedFQNs(), 1)
	}
}
