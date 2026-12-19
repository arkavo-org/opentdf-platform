package composite

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/opentdf/platform/service/internal/agentstatus"
	"github.com/opentdf/platform/service/internal/identityentities"
	"github.com/opentdf/platform/service/internal/publishingstatus"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// registerBody is a minimal composite service block. The COSE key URL is
// unreachable: NewCWTVerifier only warns when the first fetch fails.
var registerBody = `    evidence:
      issuers:
        - issuer: https://identity.arkavo.net
          cose_keys_url: http://127.0.0.1:1/.well-known/cose-keys
          audience: https://platform.arkavo.net
      seal_key: ` + testSealKey + `
      claims_chain_peps: [pep-1]
    sources:
      - id: patreon
        type: patreon-token
        issuer: https://identity.arkavo.net
        grants: [https://patreon.arkavo.com/attr/campaign, https://patreon.arkavo.com/attr/campaign-tier]
        properties_key: patreon
        infer_unknown_as_free: true
        pep_assertable: true
      - id: identity-core
        type: token-claims
        issuer: https://identity.arkavo.net
        claim: arkavo_entitlements
        grants: [https://patreon.arkavo.com/attr/arkavo-creator]
`

func TestRegister_BuildsComposite(t *testing.T) {
	svc, err := Register(loadServiceConfig(t, registerBody), testLogger(t))
	require.NoError(t, err)
	require.NotNil(t, svc)

	require.Len(t, svc.sources, 2)
	ids := make([]string, 0, len(svc.sources))
	for _, s := range svc.sources {
		ids = append(ids, s.id)
		assert.NotNil(t, s.src, s.id)
	}
	assert.Equal(t, []string{"patreon", "identity-core"}, ids)
	assert.Equal(t, "patreon", svc.sources[0].propsKey)
	assert.True(t, svc.sources[0].cap.pepAssertable)

	require.Len(t, svc.verifiers, 1)
	assert.NotNil(t, svc.verifiers["https://identity.arkavo.net"])
	assert.True(t, svc.peps["pep-1"])
	assert.Len(t, svc.sealKeys, 1)

	// An unset agent_status is a nil interface, never a typed nil *Client,
	// so the resolver's nil check withholds every agent.
	assert.True(t, svc.agentStatus == nil, "no agent_status means a nil checker")             //nolint:testifylint // assert.Nil also accepts a typed nil
	assert.True(t, svc.publishing == nil, "no publishing_status means the constraint is off") //nolint:testifylint // assert.Nil also accepts a typed nil
}

func TestRegister_PatreonIdentity(t *testing.T) {
	identityBody := strings.Replace(registerBody, `        type: patreon-token
`, `        type: patreon-identity
        deadline: 3500ms
`, 1)
	require.NotEqual(t, registerBody, identityBody)
	withClient := identityBody + `    identity_entities:
      url: https://identity.example.com
      client_id: opentdf-platform
      client_secret: s
`
	svc, err := Register(loadServiceConfig(t, withClient), testLogger(t))
	require.NoError(t, err)
	src, ok := svc.sources[0].src.(*identitySource)
	require.True(t, ok, "the patreon source is a patreon-identity source")
	assert.Equal(t, svc.sources[0].id, src.id)
	assert.Equal(t, typePatreonIdentity, src.typ)
	assert.False(t, src.unaskedFromToken, "nothing in an agent's token grants Patreon values")
	_, plain := svc.sources[1].src.(*tokenClaimsSource)
	assert.True(t, plain, "a token-claims source still reads the token and asks nobody")
	_, ok = src.looker.(*identityentities.Client)
	assert.True(t, ok, "it looks up through the identity_entities client")
	assert.Equal(t, 3500*time.Millisecond, svc.sources[0].deadline, "its own deadline")
	assert.Zero(t, svc.sources[1].deadline, "the other source keeps the global one")

	_, err = Register(loadServiceConfig(t, identityBody), testLogger(t))
	require.ErrorContains(t, err, "identity_entities")
}

func TestRegister_IdentityClaims(t *testing.T) {
	body := strings.Replace(registerBody, `        type: patreon-token
`, `        type: patreon-identity
        deadline: 3500ms
`, 1)
	body = strings.Replace(body, `        type: token-claims
`, `        type: identity-claims
        deadline: 3500ms
`, 1)
	require.Contains(t, body, "type: identity-claims")
	withClient := body + `    identity_entities:
      url: https://identity.example.com
      client_id: opentdf-platform
      client_secret: s
`
	svc, err := Register(loadServiceConfig(t, withClient), testLogger(t))
	require.NoError(t, err)
	patreonSrc, ok := svc.sources[0].src.(*identitySource)
	require.True(t, ok)
	core, ok := svc.sources[1].src.(*identitySource)
	require.True(t, ok, "identity-core reads identity")
	assert.True(t, core.unaskedFromToken, "an agent keeps its own token's entitlements")
	assert.Equal(t, "identity-core", core.id)
	assert.Equal(t, typeIdentityClaims, core.typ)
	assert.Same(t, patreonSrc.looker, core.looker, "one client, so one cache and one lookup per account")
	_, ok = core.inner.(*tokenClaimsSource)
	assert.True(t, ok, "the claim is read the way token-claims reads it")
	assert.Equal(t, 3500*time.Millisecond, svc.sources[1].deadline)

	_, err = Register(loadServiceConfig(t, body), testLogger(t))
	require.ErrorContains(t, err, "identity_entities")
}

func TestRegister_PublishingStatus(t *testing.T) {
	body := registerBody + `    constraints:
      publishing_status:
        url: https://platform.example.com
        identity_url: https://identity.example.com
        client_id: c
        client_secret: s
`
	svc, err := Register(loadServiceConfig(t, body), testLogger(t))
	require.NoError(t, err)
	_, ok := svc.publishing.(*publishingstatus.Client)
	assert.True(t, ok)

	partial := registerBody + "    constraints:\n      publishing_status:\n        url: https://platform.example.com\n"
	_, err = Register(loadServiceConfig(t, partial), testLogger(t))
	require.ErrorContains(t, err, "constraints.publishing_status")
}

func TestRegister_AgentStatus(t *testing.T) {
	body := registerBody + `    constraints:
      agent_status:
        url: https://identity.example.com
        client_id: c
        client_secret: s
`
	svc, err := Register(loadServiceConfig(t, body), testLogger(t))
	require.NoError(t, err)
	require.NotNil(t, svc.agentStatus)
	_, ok := svc.agentStatus.(*agentstatus.Client)
	assert.True(t, ok)
}

func TestRegister_RejectsInvalidConfig(t *testing.T) {
	tests := map[string]struct {
		in   config.ServiceConfig
		want string
	}{
		"no seal key": {
			in:   loadServiceConfig(t, replaceOnce(t, registerBody, "seal_key: "+testSealKey, "seal_key: \"\"")),
			want: "seal_key",
		},
		"two sources share a definition": {
			in: loadServiceConfig(t, replaceOnce(t, registerBody,
				"grants: [https://patreon.arkavo.com/attr/arkavo-creator]",
				"grants: [https://patreon.arkavo.com/attr/campaign]")),
			want: "one source owns a definition",
		},
		"unknown source type": {
			in:   loadServiceConfig(t, replaceOnce(t, registerBody, "type: token-claims", "type: live-http")),
			want: "live-http",
		},
		// Devices narrow grants by the policy file's device_rules and never
		// grant, so what they replaced fails startup, pointing there.
		"a device-class source": {
			in: loadServiceConfig(t, registerBody+`      - id: devices
        type: device-class
        issuer: https://identity.arkavo.net
        grants: [https://arkavo.ai/attr/classification]
        classes:
          managed: [https://arkavo.ai/attr/classification/value/confidential]
`),
			want: "device_rules",
		},
		"constraints.device_class_caps": {
			in: loadServiceConfig(t, registerBody+`    constraints:
      device_class_caps:
        managed: [https://patreon.arkavo.com/attr/campaign/value/13167240]
`),
			want: "device_rules",
		},
		"unknown patreon option": {
			in:   loadServiceConfig(t, replaceOnce(t, registerBody, "infer_unknown_as_free: true", "claims: [arkavo_patreon]")),
			want: "claims",
		},
		"undecodable config": {
			in:   config.ServiceConfig{"sources": "not a list"},
			want: "sources",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			svc, err := Register(tc.in, testLogger(t))
			require.Error(t, err)
			assert.Nil(t, svc)
			assert.Contains(t, err.Error(), tc.want)
		})
	}
}

// TestExampleConfigsValidate decodes the services.entityresolution block of
// each shipped example config. The seal key is a secret the deployment
// supplies, so the tests set one.
func TestExampleConfigsValidate(t *testing.T) {
	for name, wantErr := range map[string]string{
		"opentdf-patreon-prod.yaml":       "",
		"opentdf-patreon-local-test.yaml": "",
		"opentdf-arkavo-local-test.yaml":  "",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join("..", "..", "..", "..", "examples", "config", name)
			legacy, err := config.NewLegacyLoader("test", path)
			require.NoError(t, err)
			defaults, err := config.NewDefaultSettingsLoader()
			require.NoError(t, err)
			loaded, err := config.Load(t.Context(), legacy, defaults)
			require.NoError(t, err)

			cfg, present, err := DecodeConfig(loaded.Services["entityresolution"])
			require.NoError(t, err)
			require.True(t, present, "sources selects the composite")
			assert.Empty(t, cfg.Evidence.SealKey, "the deployment supplies the seal key")
			cfg.Evidence.SealKey = testSealKey
			if wantErr != "" {
				err = cfg.Validate()
				require.Error(t, err)
				assert.Contains(t, err.Error(), wantErr)
				return
			}
			require.NoError(t, cfg.Validate())
		})
	}
}

func replaceOnce(t *testing.T, s, old, repl string) string {
	t.Helper()
	require.Equal(t, 1, strings.Count(s, old), "%q must occur once", old)
	return strings.Replace(s, old, repl, 1)
}
