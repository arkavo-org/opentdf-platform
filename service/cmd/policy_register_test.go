package cmd_test

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/opentdf/platform/service/cmd"
	"github.com/stretchr/testify/require"
)

func runRegisterCmd(args ...string) (string, error) {
	c := cmd.NewPolicyRegisterCmd()
	var buf bytes.Buffer
	c.SetOut(&buf)
	c.SetErr(&buf)
	c.SetArgs(args)
	err := c.Execute()
	return buf.String(), err
}

func TestPolicyRegisterCmd_ValidateAndExport(t *testing.T) {
	t.Parallel()

	out, err := runRegisterCmd("validate", "--policy-file", "../../examples/config/policy.patreon.yaml")
	require.NoError(t, err)
	require.Contains(t, out, "register valid:")

	exportPath := filepath.Join(t.TempDir(), "register.json")
	_, err = runRegisterCmd("export", "--policy-file", "../../examples/config/policy.patreon.yaml", "--out", exportPath)
	require.NoError(t, err)

	exported, err := os.ReadFile(exportPath)
	require.NoError(t, err)
	require.Contains(t, string(exported), `"schema_version": 1`)
	require.Contains(t, string(exported), `"https://patreon.arkavo.com/attr/campaign"`)

	// Exported JSON can be checked directly by check-values.
	out, err = runRegisterCmd(
		"check-values",
		"--register", exportPath,
		"https://patreon.arkavo.com/attr/campaign/value/12345678",
		"https://arkavo.net/attr/content-category/value/none",
	)
	require.NoError(t, err)
	require.Contains(t, out, "verified 2 value FQN(s)")

	// Deprecated value is refused in sealer mode and accepted with --allow-deprecated.
	_, err = runRegisterCmd(
		"check-values",
		"--register", exportPath,
		"https://patreon.arkavo.com/attr/classification/value/paid",
	)
	require.Error(t, err)

	_, err = runRegisterCmd(
		"check-values",
		"--register", exportPath,
		"--allow-deprecated",
		"https://patreon.arkavo.com/attr/classification/value/paid",
	)
	require.NoError(t, err)
}

func TestPolicyRegisterCmd_CheckLifecycle(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	basePath := filepath.Join(dir, "base.yaml")
	candOKPath := filepath.Join(dir, "cand-ok.yaml")
	candBadPath := filepath.Join(dir, "cand-bad.yaml")

	const baseYAML = `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: legacy
    rule: anyOf
    status: deprecated
    values:
      - value: old
`
	const candOKYAML = `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: legacy
    rule: anyOf
    status: deprecated
    values:
      - value: old
  - namespace: example.com
    name: added
    rule: anyOf
    values:
      - value: v1
`
	const candBadYAML = `
namespaces:
  - name: example.com
attributes:
  - namespace: example.com
    name: legacy
    rule: anyOf
    status: active
    values:
      - value: old
`
	require.NoError(t, os.WriteFile(basePath, []byte(baseYAML), 0o600))
	require.NoError(t, os.WriteFile(candOKPath, []byte(candOKYAML), 0o600))
	require.NoError(t, os.WriteFile(candBadPath, []byte(candBadYAML), 0o600))

	out, err := runRegisterCmd("check-lifecycle", "--baseline", basePath, "--candidate", candOKPath)
	require.NoError(t, err)
	require.Contains(t, out, "lifecycle check passed")

	_, err = runRegisterCmd("check-lifecycle", "--baseline", basePath, "--candidate", candBadPath)
	require.Error(t, err)
	require.Contains(t, err.Error(), "attribute_reused")
}
