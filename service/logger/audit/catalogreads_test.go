package audit

import (
	"bytes"
	"context"
	"log/slog"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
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

// With refusals kept, a permitted event stays out of the log also when the
// request panics afterwards.
func TestAPermittedReadIsNotWrittenAfterAPanic(t *testing.T) {
	for _, counted := range []bool{true, false} {
		buf := &bytes.Buffer{}
		l := slog.New(slog.NewJSONHandler(buf, nil))
		func() {
			defer func() { _ = recover() }()
			_, _ = ContextServerInterceptor(l)(func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
				if counted {
					MarkCounted(ctx, true)
				}
				CreateAuditLogger(*l).RewrapSuccess(ctx, RewrapAuditEventParams{KeyID: "permitted"})
				CreateAuditLogger(*l).RewrapFailure(ctx, RewrapAuditEventParams{KeyID: "refused"})
				panic("boom")
			})(t.Context(), connect.NewRequest(&emptypb.Empty{}))
		}()
		assert.Equal(t, !counted, strings.Contains(buf.String(), "permitted"))
		assert.Contains(t, buf.String(), "refused")
	}
}
