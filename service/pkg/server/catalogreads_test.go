package server

import (
	"errors"
	"io"
	"os"
	"strings"
	"testing"

	"github.com/opentdf/platform/service/internal/readcount"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var errStopped = errors.New("stopped")

func countingConfig(mode ...string) *config.Config {
	return &config.Config{Mode: mode, Logger: logger.Config{
		Level: "info", Output: "stdout", Type: "json",
		CatalogReads: audit.CatalogReadsConfig{Count: true, Clients: []string{"client:catalog-node"}},
	}}
}

// stdoutOf returns what do writes to standard output.
func stdoutOf(t *testing.T, do func()) string {
	t.Helper()
	r, w, err := os.Pipe()
	require.NoError(t, err)
	saved := os.Stdout
	os.Stdout = w
	defer func() { os.Stdout = saved }()
	do()
	require.NoError(t, w.Close())
	out, err := io.ReadAll(r)
	require.NoError(t, err)
	return string(out)
}

func TestStartupAppliesTheCatalogReadSettings(t *testing.T) {
	out := stdoutOf(t, func() {
		err := withPlatformLogger(countingConfig("all"), func(log *logger.Logger) error {
			reads := log.Audit.CatalogReads()
			require.True(t, reads.Counts())
			reads.Record(readcount.Read{Kind: readcount.KindKey, Result: readcount.ResultAllowed})
			return errStopped
		})
		require.ErrorIs(t, err, errStopped)
	})
	assert.Contains(t, out, `"msg":"catalog read logging","count":true,"clients":["client:catalog-node"],"log_refusals":false}`)
	assert.Contains(t, out, `"msg":"catalog reads","kind":"key","result":"allowed","count":1`, "a stop writes what was counted")
}

// A configuration file written for an earlier version still starts.
func TestStartupIgnoresTheOldEntitlementsSetting(t *testing.T) {
	const ignored = "omit_entitlements_for is no longer used"
	for name, value := range map[string]any{"a list": []any{"client:arks-media"}, "empty": []any{""}, "a word": "x", "unset": nil} {
		t.Run(name, func(t *testing.T) {
			out := stdoutOf(t, func() {
				cfg := countingConfig("all")
				cfg.Logger.CatalogReads.OmitEntitlementsFor = value
				_, stop, err := newPlatformLogger(cfg)
				require.NoError(t, err)
				stop()
			})
			lines := 1
			if value == nil {
				lines = 0
			}
			assert.Equal(t, lines, strings.Count(out, ignored), out)
			assert.NotContains(t, out, `"level":"WARN"`)
		})
	}
}

func TestStartupSaysThatCatalogReadsAreLogged(t *testing.T) {
	out := stdoutOf(t, func() {
		cfg := countingConfig("kas")
		cfg.Logger.CatalogReads = audit.CatalogReadsConfig{}
		log, stop, err := newPlatformLogger(cfg)
		require.NoError(t, err)
		assert.False(t, log.Audit.CatalogReads().Counts())
		stop()
	})
	assert.Contains(t, out, `"msg":"catalog read logging","count":false`)
}

func TestCountingNeedsEveryServiceInThisProcess(t *testing.T) {
	for _, tc := range []struct {
		mode []string
		ok   bool
	}{
		{[]string{"all"}, true},
		{[]string{"all", "test"}, true},
		{[]string{"core", "entityresolution", "kas"}, true},
		{[]string{"core", "kas", "entityresolution", "-policy"}, true},
		{[]string{"all", "-policy"}, true},
		{[]string{"all", "-kas"}, false},
		{[]string{"all", "-entityresolution"}, false},
		{[]string{"all", "-authorization"}, false},
		{[]string{"all", "-kas", "-entityresolution"}, false},
		{[]string{"core", "entityresolution", "kas", "-kas"}, false},
		{[]string{"core", "entityresolution"}, false},
		{[]string{"core", "kas"}, false},
		{[]string{"core"}, false},
		{[]string{"kas"}, false},
		{[]string{"entityresolution"}, false},
	} {
		stdoutOf(t, func() {
			_, stop, err := newPlatformLogger(countingConfig(tc.mode...))
			if tc.ok {
				require.NoError(t, err, tc.mode)
				stop()
				return
			}
			require.ErrorIs(t, err, errCatalogReadsMode, tc.mode)
		})
	}
}

// A service with a log level of its own gets a new logger.
func TestEveryServicesLoggerCountsCatalogReads(t *testing.T) {
	for _, level := range []string{"info", "debug"} {
		t.Run(level, func(t *testing.T) {
			stdoutOf(t, func() {
				cfg := countingConfig("all")
				cfg.Services = map[string]config.ServiceConfig{"test": {"log_level": level}}
				log, stop, err := newPlatformLogger(cfg)
				require.NoError(t, err)
				defer stop()

				registration, spy := mockTestServiceRegistry(mockTestServiceOptions{serviceObject: TestService{}})
				reg := serviceregistry.NewServiceRegistry()
				require.NoError(t, reg.RegisterService(registration, "test"))
				otdf, err := mockOpenTDFServer()
				require.NoError(t, err)
				require.NoError(t, startServices(t.Context(), startServicesParams{
					cfg: cfg, otdf: otdf, logger: log, reg: reg, cacheManager: &cache.Manager{},
				}))
				require.NotEmpty(t, spy.callParams)
				params, ok := spy.callParams[0].(serviceregistry.RegistrationParams)
				require.True(t, ok)
				assert.Same(t, log.Audit.CatalogReads(), params.Logger.Audit.CatalogReads())
			})
		})
	}
}
