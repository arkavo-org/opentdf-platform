package filestore_test

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/opentdf/platform/service/policy/filestore"
	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"
)

func TestBuildRegister_RejectsInvalidConfigs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{
			name: "missing namespace name",
			yaml: `
namespaces:
  - name: ""
`,
			wantErr: "name missing",
		},
		{
			name: "padded namespace name",
			yaml: `
namespaces:
  - name: "example.com "
`,
			wantErr: "leading or trailing whitespace",
		},
		{
			name: "padded namespace fqn",
			yaml: `
namespaces:
  - name: example.com
    fqn: " https://example.com"
`,
			wantErr: "leading or trailing whitespace",
		},
		{
			name: "padded attribute name",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: "role "
    rule: anyOf
    values: [{value: a}]
`,
			wantErr: "leading or trailing whitespace",
		},
		{
			name: "padded attribute value",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: role
    rule: anyOf
    values: [{value: " a"}]
`,
			wantErr: "leading or trailing whitespace",
		},
		{
			name: "padded policy marker key",
			yaml: `
namespaces:
  - name: example.com
policy_markers:
  - key: "arkavo:test "
`,
			wantErr: "leading or trailing whitespace",
		},
		{
			name: "duplicate namespace",
			yaml: `
namespaces:
  - name: example.com
  - name: EXAMPLE.COM
`,
			wantErr: "duplicate namespace",
		},
		{
			name: "unknown namespace status",
			yaml: `
namespaces:
  - name: example.com
    status: retired
`,
			wantErr: "unknown status",
		},
		{
			name: "duplicate attribute",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: role
    rule: anyOf
    values: [{value: a}]
  - namespace: example.com
    name: ROLE
    rule: anyOf
    values: [{value: b}]
`,
			wantErr: "duplicate attribute",
		},
		{
			name: "unknown attribute status",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: role
    rule: anyOf
    status: bogus
    values: [{value: a}]
`,
			wantErr: "unknown status",
		},
		{
			name: "dynamic with static values",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: campaign
    rule: anyOf
    dynamic: true
    values: [{value: "123"}]
`,
			wantErr: "marked dynamic but also declares",
		},
		{
			name: "dynamic hierarchy",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: level
    rule: hierarchy
    values: []
`,
			wantErr: "cannot be dynamic",
		},
		{
			name: "invalid value_pattern regex",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: campaign
    rule: anyOf
    dynamic: true
    value_pattern: "[unclosed"
    values: []
`,
			wantErr: "invalid value_pattern",
		},
		{
			name: "static value fails value_pattern",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: code
    rule: anyOf
    value_pattern: "^[0-9]+$"
    values: [{value: abc}]
`,
			wantErr: "does not match value_pattern",
		},
		{
			name: "duplicate value",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: kind
    rule: anyOf
    values: [{value: a}, {value: A}]
`,
			wantErr: "duplicate value",
		},
		{
			name: "duplicate action",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: kind
    rule: anyOf
    actions: [read, READ]
    values: [{value: a}]
`,
			wantErr: "duplicate action",
		},
		{
			name: "unknown freshness route",
			yaml: `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: kind
    rule: anyOf
    freshness:
      route: carrier-pigeon
    values: [{value: a}]
`,
			wantErr: "unknown freshness.route",
		},
		{
			name: "policy marker missing key",
			yaml: `
namespaces:
  - name: example.com
policy_markers:
  - key: ""
`,
			wantErr: "key missing",
		},
		{
			name: "duplicate policy marker",
			yaml: `
namespaces:
  - name: example.com
policy_markers:
  - key: arkavo:components
  - key: ARKAVO:COMPONENTS
`,
			wantErr: "duplicate policy_marker",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			path := filepath.Join(t.TempDir(), "policy.yaml")
			require.NoError(t, os.WriteFile(path, []byte(tc.yaml), 0o600))
			_, err := filestore.NewStoreFromFile(path)
			require.Error(t, err)
			require.Contains(t, err.Error(), tc.wantErr)
		})
	}
}

func TestRegister_ValidateStrict(t *testing.T) {
	t.Parallel()

	const incomplete = `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: campaign
    rule: anyOf
    values: []
policy_markers:
  - key: arkavo:test
`
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte(incomplete), 0o600))

	reg, err := filestore.LoadRegister(path)
	require.NoError(t, err)
	errs := reg.ValidateStrict()
	require.NotEmpty(t, errs)

	var joined strings.Builder
	for _, e := range errs {
		joined.WriteString(e.Error())
		joined.WriteByte('\n')
	}
	msg := joined.String()
	require.Contains(t, msg, "lifecycle_policy")
	require.Contains(t, msg, "missing authority")
	require.Contains(t, msg, "missing grantor")
	require.Contains(t, msg, "missing freshness.route")
	require.Contains(t, msg, "missing value_pattern")
	require.Contains(t, msg, "missing canonical_form")
	require.Contains(t, msg, "missing version")
}

func TestRegister_ValidateValueFQN(t *testing.T) {
	t.Parallel()

	reg, err := filestore.LoadRegister("../../../examples/config/policy.patreon.yaml")
	require.NoError(t, err)

	validActive := []string{
		"https://patreon.arkavo.com/attr/campaign/value/12345678",
		"https://patreon.arkavo.com/attr/campaign-tier/value/12345678_tier-999",
		"https://patreon.arkavo.com/attr/campaign-tier/value/12345678_gold-tier",
		"https://patreon.arkavo.com/attr/arkavo-creator/value/publish",
		"https://arkavo.net/attr/creator/value/3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
		"https://arkavo.net/attr/purchase/value/3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
		"https://arkavo.net/attr/official/value/3f1c9e2a-7b4d-4e8f-9a21-5c6d7e8f9a0b",
		"https://arkavo.net/attr/content-category/value/none",
		"https://arkavo.net/attr/content-category/value/nudity",
		"https://arkavo.net/attr/content-category/value/violence",
	}
	for _, fqn := range validActive {
		require.NoError(t, reg.ValidateValueFQN(fqn, false), "expected valid: %s", fqn)
	}

	invalid := []struct {
		fqn     string
		wantErr string
	}{
		{"https://patreon.arkavo.com/attr/campaign/value/not-digits", "does not match pattern"},
		{"https://patreon.arkavo.com/attr/campaign-tier/value/123_gold-", "not a valid OpenTDF attribute value FQN"},
		{"https://patreon.arkavo.com/attr/campaign", "must have form"},
		{"https://arkavo.net/attr/creator/value/3F1C9E2A-7B4D-4E8F-9A21-5C6D7E8F9A0B", "does not match pattern"},
		{"https://arkavo.net/attr/content-category/value/gore", "not in attribute"},
		{"https://arkavo.net/attr/content-category/value/None", "canonical FQN"},
		{"https://Arkavo.Net/attr/content-category/value/none", "canonical lowercase"},
		{"https://arkavo.net/attr/content-category/VALUE/none", "canonical lowercase"},
		{"https://patreon.arkavo.com/attr/content-category/value/none", "unknown attribute"},
		{"https://patreon.arkavo.com/attr/campaign/value/123/extra", "not a valid OpenTDF attribute value FQN"},
		{"not-an-fqn", "not a valid OpenTDF attribute value FQN"},
	}
	for _, tc := range invalid {
		err := reg.ValidateValueFQN(tc.fqn, false)
		require.Error(t, err, "expected invalid: %s", tc.fqn)
		require.Contains(t, err.Error(), tc.wantErr)
	}

	// Deprecated definitions are rejected for sealers (allowDeprecated=false)
	// and accepted for readers of sealed data (allowDeprecated=true).
	const deprecatedFQN = "https://patreon.arkavo.com/attr/classification/value/paid"
	require.Error(t, reg.ValidateValueFQN(deprecatedFQN, false))
	require.NoError(t, reg.ValidateValueFQN(deprecatedFQN, true))
}

func TestRegister_ValidateValueFQN_EdgeCases(t *testing.T) {
	t.Parallel()

	const policyYAML = `
namespaces:
  - name: active.example
    status: active
  - name: retired.example
    status: deprecated
  - name: paused.example
    status: inert
attributes:
  - namespace: active.example
    name: tier
    rule: anyOf
    values:
      - value: Gold
  - namespace: active.example
    name: permissive-dyn
    rule: anyOf
    dynamic: true
    value_pattern: '^[a-z0-9-]+$'
    values: []
  - namespace: retired.example
    name: item
    rule: anyOf
    status: active
    values:
      - value: ok
        status: active
  - namespace: paused.example
    name: item
    rule: anyOf
    status: active
    values:
      - value: ok
        status: active
`
	p := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(p, []byte(policyYAML), 0o600))
	reg, err := filestore.LoadRegister(p)
	require.NoError(t, err)

	// Mixed-case declared value ("Gold") exports canonical lowercase FQN, which
	// must pass validation while the display spelling fails with canonical FQN.
	require.NoError(t, reg.ValidateValueFQN("https://active.example/attr/tier/value/gold", false))
	err = reg.ValidateValueFQN("https://active.example/attr/tier/value/Gold", false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "must match canonical FQN")

	// Trailing hyphen is rejected by PDP identifier.Parse even when value_pattern allows it.
	err = reg.ValidateValueFQN("https://active.example/attr/permissive-dyn/value/abc-", false)
	require.Error(t, err)
	require.Contains(t, err.Error(), "not a valid OpenTDF attribute value FQN")
	require.NoError(t, reg.ValidateValueFQN("https://active.example/attr/permissive-dyn/value/abc-1", false))

	// Deprecated or inert parent namespace blocks sealer mode even when the
	// attribute and value remain active, while reader mode accepts it.
	for _, fqn := range []string{
		"https://retired.example/attr/item/value/ok",
		"https://paused.example/attr/item/value/ok",
	} {
		err = reg.ValidateValueFQN(fqn, false)
		require.Error(t, err, "sealer mode must reject %s", fqn)
		require.Contains(t, err.Error(), "namespace")
		require.NoError(t, reg.ValidateValueFQN(fqn, true), "reader mode must accept %s", fqn)
	}
}

func TestCheckLifecycle(t *testing.T) {
	t.Parallel()

	loadInline := func(t *testing.T, raw string) *filestore.Register {
		t.Helper()
		p := filepath.Join(t.TempDir(), "policy.yaml")
		require.NoError(t, os.WriteFile(p, []byte(raw), 0o600))
		reg, err := filestore.LoadRegister(p)
		require.NoError(t, err)
		return reg
	}

	const baseYAML = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: deprecated
attributes:
  - namespace: core.example
    name: rank
    rule: hierarchy
    values:
      - value: top
      - value: mid
      - value: low
  - namespace: core.example
    name: tags
    rule: allOf
    values:
      - value: a
      - value: b
  - namespace: core.example
    name: retired-attr
    rule: anyOf
    status: deprecated
    values:
      - value: old
        status: deprecated
  - namespace: core.example
    name: dyn
    rule: anyOf
    dynamic: true
    values: []
policy_markers:
  - key: arkavo:v1
    status: deprecated
  - key: arkavo:v2
    status: active
`

	t.Run("additive change and deprecation allowed", func(t *testing.T) {
		t.Parallel()
		const nextYAML = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: deprecated
  - name: new.example
    status: active
attributes:
  - namespace: core.example
    name: rank
    rule: hierarchy
    values:
      - value: top
      - value: mid
      - value: low
      - value: lowest
  - namespace: core.example
    name: tags
    rule: allOf
    status: deprecated
    values:
      - value: a
        status: deprecated
      - value: b
        status: deprecated
      - value: c
  - namespace: core.example
    name: retired-attr
    rule: anyOf
    status: deprecated
    values:
      - value: old
        status: deprecated
  - namespace: core.example
    name: dyn
    rule: anyOf
    dynamic: true
    values: []
  - namespace: new.example
    name: fresh
    rule: anyOf
    values:
      - value: one
policy_markers:
  - key: arkavo:v1
    status: deprecated
  - key: arkavo:v2
    status: deprecated
  - key: arkavo:v3
    status: active
`
		violations := filestore.CheckLifecycle(loadInline(t, baseYAML), loadInline(t, nextYAML))
		require.Empty(t, violations)
	})

	t.Run("breaking changes detected", func(t *testing.T) {
		t.Parallel()
		const brokenYAML = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: active
attributes:
  - namespace: core.example
    name: rank
    rule: hierarchy
    values:
      - value: low
      - value: mid
      - value: top
  - namespace: core.example
    name: tags
    rule: anyOf
    values:
      - value: a
  - namespace: core.example
    name: retired-attr
    rule: anyOf
    status: active
    values:
      - value: old
        status: active
  - namespace: core.example
    name: dyn
    rule: anyOf
    values:
      - value: static-now
policy_markers:
  - key: arkavo:v1
    status: active
`
		violations := filestore.CheckLifecycle(loadInline(t, baseYAML), loadInline(t, brokenYAML))
		codes := map[string]bool{}
		for _, v := range violations {
			codes[v.Code] = true
		}
		require.True(t, codes["namespace_reused"], "violations: %v", violations)
		require.True(t, codes["hierarchy_reordered"], "violations: %v", violations)
		require.True(t, codes["attribute_rule_changed"], "violations: %v", violations)
		require.True(t, codes["value_removed"], "violations: %v", violations)
		require.True(t, codes["attribute_reused"], "violations: %v", violations)
		require.True(t, codes["value_reused"], "violations: %v", violations)
		require.True(t, codes["attribute_dynamic_changed"], "violations: %v", violations)
		require.True(t, codes["marker_removed"], "violations: %v", violations)
		require.True(t, codes["marker_reused"], "violations: %v", violations)
	})

	t.Run("removed namespace and attribute detected", func(t *testing.T) {
		t.Parallel()
		const strippedYAML = `
namespaces:
  - name: core.example
attributes: []
`
		violations := filestore.CheckLifecycle(loadInline(t, baseYAML), loadInline(t, strippedYAML))
		codes := map[string]bool{}
		for _, v := range violations {
			codes[v.Code] = true
		}
		require.True(t, codes["namespace_removed"], "violations: %v", violations)
		require.True(t, codes["attribute_removed"], "violations: %v", violations)
	})

	t.Run("deprecation is terminal, pattern changes and marker case renames detected", func(t *testing.T) {
		t.Parallel()
		const strictBase = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: deprecated
  - name: staging.example
    status: inert
attributes:
  - namespace: core.example
    name: campaign
    rule: anyOf
    dynamic: true
    value_pattern: '^[0-9]+$'
    values: []
  - namespace: core.example
    name: retired
    rule: anyOf
    status: deprecated
    values:
      - value: old
        status: deprecated
  - namespace: staging.example
    name: future
    rule: anyOf
    status: inert
    values:
      - value: v1
        status: inert
policy_markers:
  - key: arkavo:v1
    status: deprecated
  - key: arkavo:fpsProfile
    status: active
`
		// Initially inert names may transition to active cleanly.
		const activateInert = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: deprecated
  - name: staging.example
    status: active
attributes:
  - namespace: core.example
    name: campaign
    rule: anyOf
    dynamic: true
    value_pattern: '^[0-9]+$'
    values: []
  - namespace: core.example
    name: retired
    rule: anyOf
    status: deprecated
    values:
      - value: old
        status: deprecated
  - namespace: staging.example
    name: future
    rule: anyOf
    status: active
    values:
      - value: v1
        status: active
policy_markers:
  - key: arkavo:v1
    status: deprecated
  - key: arkavo:fpsProfile
    status: active
`
		require.Empty(t, filestore.CheckLifecycle(loadInline(t, strictBase), loadInline(t, activateInert)))

		// Transitioning deprecated -> inert, mutating established value_pattern,
		// and case-only renaming a policy marker must all be rejected.
		const badTransitions = `
namespaces:
  - name: core.example
    status: active
  - name: old.example
    status: inert
  - name: staging.example
    status: inert
attributes:
  - namespace: core.example
    name: campaign
    rule: anyOf
    dynamic: true
    value_pattern: '^[0-9]{8}$'
    values: []
  - namespace: core.example
    name: retired
    rule: anyOf
    status: inert
    values:
      - value: old
        status: inert
  - namespace: staging.example
    name: future
    rule: anyOf
    status: inert
    values:
      - value: v1
        status: inert
policy_markers:
  - key: arkavo:v1
    status: inert
  - key: arkavo:fpsprofile
    status: active
`
		violations := filestore.CheckLifecycle(loadInline(t, strictBase), loadInline(t, badTransitions))
		codes := map[string]bool{}
		for _, v := range violations {
			codes[v.Code] = true
		}
		require.True(t, codes["namespace_reused"], "violations: %v", violations)
		require.True(t, codes["attribute_reused"], "violations: %v", violations)
		require.True(t, codes["value_reused"], "violations: %v", violations)
		require.True(t, codes["marker_reused"], "violations: %v", violations)
		require.True(t, codes["value_pattern_changed"], "violations: %v", violations)
		require.True(t, codes["marker_removed"], "violations: %v", violations)
	})
}

func TestStore_DeprecatedAttributeRemainsActiveForPDP(t *testing.T) {
	t.Parallel()

	store, err := filestore.NewStoreFromFile("../../../examples/config/policy.patreon.yaml")
	require.NoError(t, err)

	activeAttrs, err := store.ListActiveAttributes(context.Background())
	require.NoError(t, err)

	found := false
	for _, a := range activeAttrs {
		if a.GetFqn() == "https://patreon.arkavo.com/attr/classification" {
			found = true
			break
		}
	}
	require.True(t, found, "deprecated definitions must stay active in the PDP store so sealed data remains resolvable")
}

func TestCommittedRegisters_ValidAndUpToDate(t *testing.T) {
	t.Parallel()

	pairs := []struct {
		policyPath   string
		registerPath string
	}{
		{
			policyPath:   "../../../examples/config/policy.patreon.yaml",
			registerPath: "../../../examples/config/register.patreon.json",
		},
		{
			policyPath:   "../../../examples/config/policy.arkavo.yaml",
			registerPath: "../../../examples/config/register.arkavo.json",
		},
	}

	for _, pair := range pairs {
		t.Run(filepath.Base(pair.policyPath), func(t *testing.T) {
			t.Parallel()

			store, err := filestore.NewStoreFromFile(pair.policyPath)
			require.NoError(t, err)
			reg := store.Register()
			require.NotNil(t, reg)

			errs := reg.ValidateStrict()
			require.Empty(t, errs, "strict register validation errors: %v", errs)

			want, err := reg.MarshalJSONIndent()
			require.NoError(t, err)

			got, err := os.ReadFile(pair.registerPath)
			require.NoError(t, err, "committed register JSON missing; regenerate with `go run . policy register export`")
			require.True(t, bytes.Equal(want, got),
				"%s is out of date with %s; regenerate with `cd service && go run . policy register export --policy-file %s --out %s`",
				pair.registerPath, pair.policyPath, pair.policyPath, pair.registerPath)

			// Round-trip through LoadRegister on the JSON artifact.
			loaded, err := filestore.LoadRegister(pair.registerPath)
			require.NoError(t, err)
			require.Empty(t, filestore.CheckLifecycle(reg, loaded))
		})
	}
}

func TestCommittedConfigs_SourceGrantsExistInPolicyRegister(t *testing.T) {
	t.Parallel()

	type partialConfig struct {
		Services struct {
			EntityResolution struct {
				Sources []struct {
					ID     string   `yaml:"id"`
					Grants []string `yaml:"grants"`
				} `yaml:"sources"`
			} `yaml:"entityresolution"`
		} `yaml:"services"`
	}

	pairs := []struct {
		configPath string
		policyPath string
	}{
		{
			configPath: "../../../examples/config/opentdf-patreon-prod.yaml",
			policyPath: "../../../examples/config/policy.patreon.yaml",
		},
		{
			configPath: "../../../examples/config/opentdf-arkavo-local-test.yaml",
			policyPath: "../../../examples/config/policy.arkavo.yaml",
		},
	}

	for _, pair := range pairs {
		t.Run(filepath.Base(pair.configPath), func(t *testing.T) {
			t.Parallel()

			reg, err := filestore.LoadRegister(pair.policyPath)
			require.NoError(t, err)

			attrStatus := map[string]string{}
			for _, a := range reg.Attributes {
				attrStatus[a.FQN] = a.Status
			}

			raw, err := os.ReadFile(pair.configPath)
			require.NoError(t, err)
			var cfg partialConfig
			require.NoError(t, yaml.Unmarshal(raw, &cfg))
			require.NotEmpty(t, cfg.Services.EntityResolution.Sources)

			for _, src := range cfg.Services.EntityResolution.Sources {
				for _, grant := range src.Grants {
					fqn := strings.ToLower(grant)
					status, ok := attrStatus[fqn]
					require.True(t, ok, "source %q grants %q, which is not declared in %s", src.ID, fqn, pair.policyPath)
					require.Equal(t, filestore.StatusActive, status, "source %q grants %q, whose status in %s is %q (expected active)", src.ID, fqn, pair.policyPath, status)
				}
			}
		})
	}
}
