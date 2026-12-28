package access

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/opentdf/platform/lib/ocrypto"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/trust"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

// attributesRequiredKAS is takedownKAS with require_data_attributes on.
func attributesRequiredKAS(t *testing.T) *Provider {
	t.Helper()
	p := takedownKAS(t)
	p.RequireDataAttributes = true
	return p
}

func TestDecodeKASConfig_RequireDataAttributes(t *testing.T) {
	const env = "TEST_SERVICES_KAS_REQUIRE_DATA_ATTRIBUTES"
	for _, tc := range []struct {
		name, yaml, env string
		want            bool
	}{
		{"unset is off", "", "", false},
		{"on", "    require_data_attributes: true\n", "", true},
		{"off", "    require_data_attributes: false\n", "", false},
		{"the environment overrides the YAML key", "    require_data_attributes: false\n", "true", true},
		{"the environment alone has no effect", "", "true", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.env != "" {
				t.Setenv(env, tc.env)
			}
			cfg, err := kasConfigFrom(t, tc.yaml)
			require.NoError(t, err)
			assert.Equal(t, tc.want, cfg.RequireDataAttributes)
		})
	}
	t.Run("anything but a boolean fails", func(t *testing.T) {
		t.Setenv(env, "deny")
		_, err := kasConfigFrom(t, "    require_data_attributes: false\n")
		require.Error(t, err)
	})
}

// The log says when the setting is on, at startup and at a configuration change.
func TestApplyConfig_LogsRequireDataAttributes(t *testing.T) {
	for _, required := range []bool{false, true} {
		log, buf := newBufferLogger()
		p := &Provider{Logger: log}
		p.ApplyConfig(KASConfig{RequireDataAttributes: required}, nil)
		assert.Equal(t, required, strings.Contains(buf.String(), `"msg":"policies without data attributes are refused"`))
	}
}

// By default such a policy is released without an access decision.
func TestNoDataAttributes_ReleasedByDefault(t *testing.T) {
	for name, body := range attributelessPolicies(uuid.New()) {
		t.Run(name, func(t *testing.T) {
			p := takedownKAS(t)
			results := rewrapAudited(t, p, "user-1", []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{
				requestWithBody(t, body, "p1", "kao-1", "kao-2"),
			})
			assertReleased(t, results, "p1", 2)
			authz, ok := p.SDK.AuthorizationV2.(*permittingAuthz)
			require.True(t, ok)
			assert.Empty(t, authz.askedFQNs())
		})
	}
}

// With data attributes required, nobody gets the key of a policy that has none,
// and the authorization service isn't asked.
func TestNoDataAttributes_V2(t *testing.T) {
	for name, body := range attributelessPolicies(uuid.New()) {
		for _, enforceDissem := range []bool{false, true} {
			t.Run(fmt.Sprint(name, ", enforce_dissem ", enforceDissem), func(t *testing.T) {
				p := attributesRequiredKAS(t)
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
	p := attributesRequiredKAS(t)
	_, err := rewrapV1(t, p, v1SRT(t, requestWithBody(t, attributelessPolicies(uuid.New())["empty"], "x", "kao-0")))
	require.Error(t, err)
	assert.Equal(t, connect.CodePermissionDenied, connect.CodeOf(err))
	assert.Contains(t, err.Error(), errWordNoDataAttributes)
}

func TestNoDataAttributes_MixedBulk(t *testing.T) {
	p := attributesRequiredKAS(t)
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
	p := attributesRequiredKAS(t)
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
	p := attributesRequiredKAS(t)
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
		p.RequireDataAttributes = true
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
		p.RequireDataAttributes = true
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
	p := attributesRequiredKAS(t)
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

// The decision step alone follows the setting too, whatever dissem says.
func TestCanAccess_NoDataAttributes(t *testing.T) {
	for _, required := range []bool{false, true} {
		for _, enforceDissem := range []bool{false, true} {
			p, authz, _ := abacProvider(enforceDissem)
			p.RequireDataAttributes = required
			policies := []*Policy{noAttrPolicy(), dissemPolicy(false, listedDID), attrPolicy()}
			res, err := p.canAccess(t.Context(), &entity.Token{Jwt: "raw"}, policies, nil, listedDID)
			require.NoError(t, err)
			got := accessByPolicy(t, res)
			assert.Equal(t, map[*Policy]bool{policies[0]: !required, policies[1]: !required, policies[2]: true}, got)
			assert.Len(t, authz.askedFQNs(), 1)
		}
	}
}
