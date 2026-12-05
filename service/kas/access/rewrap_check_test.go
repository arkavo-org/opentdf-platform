package access

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"connectrpc.com/connect"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/service/logger"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func checkRequests() []*kaspb.UnsignedRewrapRequest_WithPolicyRequest {
	kao := func(id, keyType string) *kaspb.UnsignedRewrapRequest_WithKeyAccessObject {
		return &kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
			KeyAccessObjectId: id,
			KeyAccessObject:   &kaspb.KeyAccess{KeyType: keyType},
		}
	}
	return []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
		{Policy: &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "p1"}, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
			kao("a", "mlkem-wrapped"), kao("b", "wrapped"),
		}},
		{Policy: &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "p2"}, KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{
			kao("c", "mlkem-wrapped"),
		}},
	}
}

func TestNewRewrapCheckRequest(t *testing.T) {
	reqs := checkRequests()
	header := http.Header{"User-Agent": {"viewer/1"}}
	got := newRewrapCheckRequest(&entityInfo{EntityID: "sub-1", ClientID: "client-1"}, "PEM", reqs, "203.0.113.7:4433", header)

	assert.Equal(t, "sub-1", got.EntityID)
	assert.Equal(t, "client-1", got.ClientID)
	assert.Equal(t, "PEM", got.ClientPublicKey)
	assert.Equal(t, "203.0.113.7:4433", got.Peer)
	assert.Equal(t, 3, got.KeyAccessObjects)
	assert.Equal(t, 2, got.MLKEMKeyAccessObjects)
	assert.Len(t, got.Requests, 2)

	// The check gets a copy of the headers, not the request's own.
	got.Header.Set("User-Agent", "changed")
	assert.Equal(t, "viewer/1", header.Get("User-Agent"))
}

type recordingCheck struct {
	name  string
	err   error
	calls *[]string
}

func (c recordingCheck) Name() string { return c.name }

func (c recordingCheck) CheckRewrap(_ context.Context, _ *RewrapCheckRequest) error {
	*c.calls = append(*c.calls, c.name)
	return c.err
}

func TestRunRewrapChecks(t *testing.T) {
	req := newRewrapCheckRequest(&entityInfo{EntityID: "sub-1"}, "", checkRequests(), "", nil)

	for _, tc := range []struct {
		name      string
		err       error
		wantCode  connect.Code
		wantCalls []string
	}{
		{"all pass", nil, 0, []string{"first", "second", "third"}},
		{"refusal is forbidden", RefuseRewrap("too many keys this hour"), connect.CodePermissionDenied, []string{"first", "second"}},
		{"a connect error passes through", connect.NewError(connect.CodeResourceExhausted, errors.New("slow down")), connect.CodeResourceExhausted, []string{"first", "second"}},
		{"any other error fails closed", errors.New("fraud backend unreachable"), connect.CodeInternal, []string{"first", "second"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var calls []string
			p := &Provider{Logger: logger.CreateTestLogger(), RewrapChecks: []RewrapCheck{
				recordingCheck{name: "first", calls: &calls},
				recordingCheck{name: "second", err: tc.err, calls: &calls},
				recordingCheck{name: "third", calls: &calls},
			}}
			err := p.runRewrapChecks(t.Context(), req)
			assert.Equal(t, tc.wantCalls, calls, "checks run in order and stop at the first refusal")
			if tc.err == nil {
				require.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Equal(t, tc.wantCode, connect.CodeOf(err))
			// Neither the reason nor the check's name reaches the caller.
			assert.NotContains(t, err.Error(), "too many keys this hour")
			assert.NotContains(t, err.Error(), "fraud backend")
			assert.NotContains(t, err.Error(), "second")
		})
	}
}

func TestRewrapCheckFunc(t *testing.T) {
	var seen *RewrapCheckRequest
	check := RewrapCheckFunc{CheckName: "volume", Func: func(_ context.Context, req *RewrapCheckRequest) error {
		seen = req
		if req.MLKEMKeyAccessObjects > 1 {
			return RefuseRewrap("volume")
		}
		return nil
	}}
	p := &Provider{Logger: logger.CreateTestLogger(), RewrapChecks: []RewrapCheck{check}}
	req := newRewrapCheckRequest(&entityInfo{EntityID: "sub-1"}, "", checkRequests(), "", nil)

	err := p.runRewrapChecks(t.Context(), req)
	assert.Equal(t, "volume", check.Name())
	assert.Same(t, req, seen)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
}

func TestDecodeKASConfig_MaxMLKEMKAOsPerRequest(t *testing.T) {
	t.Run("unset is the default", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "")
		require.NoError(t, err)
		assert.Equal(t, 0, cfg.MaxMLKEMKAOsPerRequest)
		assert.Equal(t, DefaultMaxMLKEMKAOsPerRequest, (&Provider{KASConfig: cfg}).maxMLKEMKAOs())
	})
	t.Run("from YAML", func(t *testing.T) {
		cfg, err := kasConfigFrom(t, "    max_mlkem_kaos_per_request: 32\n")
		require.NoError(t, err)
		assert.Equal(t, 32, cfg.MaxMLKEMKAOsPerRequest)
	})
	t.Run("the environment alone has no effect without the YAML key", func(t *testing.T) {
		t.Setenv("TEST_SERVICES_KAS_MAX_MLKEM_KAOS_PER_REQUEST", "16")
		cfg, err := kasConfigFrom(t, "")
		require.NoError(t, err)
		assert.Equal(t, 0, cfg.MaxMLKEMKAOsPerRequest)
	})
	t.Run("environment overrides the YAML key", func(t *testing.T) {
		t.Setenv("TEST_SERVICES_KAS_MAX_MLKEM_KAOS_PER_REQUEST", "16")
		cfg, err := kasConfigFrom(t, "    max_mlkem_kaos_per_request: 32\n")
		require.NoError(t, err)
		assert.Equal(t, 16, cfg.MaxMLKEMKAOsPerRequest)
	})
	t.Run("negative fails", func(t *testing.T) {
		_, err := kasConfigFrom(t, "    max_mlkem_kaos_per_request: -1\n")
		require.ErrorIs(t, err, ErrConfig)
	})
	t.Run("not a number fails", func(t *testing.T) {
		t.Setenv("TEST_SERVICES_KAS_MAX_MLKEM_KAOS_PER_REQUEST", "lots")
		_, err := kasConfigFrom(t, "    max_mlkem_kaos_per_request: 32\n")
		require.Error(t, err)
	})
}
