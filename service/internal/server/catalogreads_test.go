package server

import (
	"bytes"
	"context"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/opentdf/platform/service/pkg/cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

// The mark of a counted read reaches the services a request calls in this
// process, and a caller from outside cannot set it.
func TestCountedReadsStayWithinTheProcess(t *testing.T) {
	s, err := NewOpenTDFServer(Config{
		WellKnownConfigRegister: func(string, any) error { return nil },
	}, logger.CreateTestLogger(), &cache.Manager{})
	require.NoError(t, err)

	const procedure = "/test.Service/Do"
	mode, keeps := audit.ReadMode(-1), false
	register := func(rpc *ConnectRPC) {
		rpc.Mux.Handle(procedure, connect.NewUnaryHandler(procedure,
			func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				mode, keeps = audit.ReadModeOf(ctx), audit.KeepsRefusals(ctx)
				return connect.NewResponse(&emptypb.Empty{}), nil
			}, rpc.Interceptors...))
	}
	register(s.ConnectRPC)
	register(s.ConnectRPCInProcess.ConnectRPC)

	ask := func(ctx context.Context, conn connect.HTTPClient, url string, opts ...connect.ClientOption) audit.ReadMode {
		t.Helper()
		mode = -1
		req := connect.NewRequest(&emptypb.Empty{})
		if len(opts) == 0 {
			req.Header().Set("X-Counted-Read", "1")
		}
		_, err := connect.NewClient[emptypb.Empty, emptypb.Empty](conn, url+procedure, opts...).CallUnary(ctx, req)
		require.NoError(t, err)
		return mode
	}

	counted := audit.ContextWithActorID(t.Context(), "someone")
	audit.MarkCounted(counted, false)
	inside := s.ConnectRPCInProcess.Conn()
	assert.Equal(t, audit.ReadCounted, ask(counted, inside.Client, inside.Endpoint, inside.Options...))
	assert.False(t, keeps)
	audit.MarkCounted(counted, true)
	assert.Equal(t, audit.ReadCounted, ask(counted, inside.Client, inside.Endpoint, inside.Options...))
	assert.True(t, keeps, "whether refusals are written is passed on too")
	assert.Equal(t, audit.ReadLogged, ask(t.Context(), inside.Client, inside.Endpoint, inside.Options...))

	outside := httptest.NewServer(http.Handler(s.ConnectRPC.Mux))
	defer outside.Close()
	assert.Equal(t, audit.ReadLogged, ask(t.Context(), outside.Client(), outside.URL))
}

// A panic while a catalog read is handled leaves a fixed message: net/http
// would write its value and the caller's address.
func TestAPanicInACountedReadWritesNoDetail(t *testing.T) {
	const secret = "someone's catalog"
	for name, tc := range map[string]struct {
		mark func(context.Context)
		full bool
	}{
		"counted":   {func(ctx context.Context) { audit.MarkCounted(ctx, false) }, false},
		"undecided": {audit.MarkUndecided, false},
		"logged":    {func(context.Context) {}, true},
	} {
		t.Run(name, func(t *testing.T) {
			var out syncBuffer
			log := &logger.Logger{
				Logger: slog.New(logger.NewContextHandler(slog.NewTextHandler(&out, nil))),
				Audit:  audit.CreateAuditLogger(*slog.New(slog.NewTextHandler(&out, nil))),
			}
			s, err := NewOpenTDFServer(Config{
				WellKnownConfigRegister: func(string, any) error { return nil },
			}, log, &cache.Manager{})
			require.NoError(t, err)
			const procedure = "/test.Service/Do"
			s.ConnectRPC.Mux.Handle(procedure, connect.NewUnaryHandler(procedure,
				func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
					tc.mark(ctx)
					panic(secret)
				}, s.ConnectRPC.Interceptors...))

			srv := httptest.NewUnstartedServer(s.HTTPServer.Handler)
			srv.Config.ErrorLog = stdlog.New(&out, "", 0)
			srv.Start()
			_, err = connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+procedure).
				CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
			require.Error(t, err)
			srv.Close()

			assert.Equal(t, tc.full, strings.Contains(out.String(), secret))
			assert.Equal(t, tc.full, strings.Contains(out.String(), "127.0.0.1"))
			if !tc.full {
				assert.Equal(t, connect.CodeInternal, connect.CodeOf(err))
				assert.NotContains(t, err.Error(), secret)
				assert.Contains(t, out.String(), "panic while handling a catalog read")
			}
		})
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
