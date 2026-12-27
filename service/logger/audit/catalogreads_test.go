package audit

import (
	"log/slog"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestCatalogReadsAreOffByDefault(t *testing.T) {
	r, err := NewCatalogReads(CatalogReadsConfig{}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	assert.False(t, r.Counts())
	assert.False(t, r.AskedBy("client:catalog-node", "read"))
	assert.False(t, r.LogsRefusals())
	assert.False(t, r.OmitsEntitlements("client:arks-media"))

	var none *CatalogReads
	assert.False(t, none.Counts())
	assert.False(t, none.AskedBy("client:catalog-node", "read"))
	assert.False(t, none.OmitsEntitlements("client:arks-media"))
	none.Start()()
	none.Flush()
}

func TestCatalogReadsMatchOnlyTheirClientsReads(t *testing.T) {
	r, err := NewCatalogReads(CatalogReadsConfig{Count: true, Clients: []string{"client:catalog-node"}}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	assert.True(t, r.AskedBy("client:catalog-node", "read"))
	assert.False(t, r.AskedBy("client:catalog-node", "publish"))
	assert.False(t, r.AskedBy("client:catalog-node", ""))
	assert.False(t, r.AskedBy("client:catalog-node-2", "read"))
	assert.False(t, r.AskedBy("", "read"))
}

func TestCatalogReadsConfigMistakesAreErrors(t *testing.T) {
	for name, cfg := range map[string]CatalogReadsConfig{
		"no clients":             {Count: true},
		"empty client":           {Count: true, Clients: []string{""}},
		"refusals without count": {LogRefusals: true, Clients: []string{"client:catalog-node"}},
		"clients without count":  {Clients: []string{"client:catalog-node"}},
		"empty omit client":      {OmitEntitlementsFor: []string{""}},
	} {
		t.Run(name, func(t *testing.T) {
			_, err := NewCatalogReads(cfg, slog.New(slog.DiscardHandler))
			assert.Error(t, err)
		})
	}
}

func TestLoggersMadeFromOneShareItsCatalogReads(t *testing.T) {
	r, err := NewCatalogReads(CatalogReadsConfig{Count: true, Clients: []string{"c"}}, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	l := CreateAuditLogger(*slog.New(slog.DiscardHandler))
	assert.Nil(t, l.CatalogReads())
	l.SetCatalogReads(r)
	assert.Same(t, r, l.With("namespace", "kas").CatalogReads())
}
