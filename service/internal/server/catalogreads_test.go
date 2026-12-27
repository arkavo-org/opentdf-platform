package server

import (
	"bytes"
	"context"
	stdlog "log"
	"log/slog"
	"net/http"
	"net/http/httptest"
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

// panicking serves a handler that marks its request and panics with value, and
// returns what a caller gets and every line written.
func panicking(t *testing.T, mark func(context.Context), value any, opts ...connect.ClientOption) (string, error) {
	t.Helper()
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
			mark(ctx)
			panic(value)
		}, s.ConnectRPC.Interceptors...))

	srv := httptest.NewUnstartedServer(s.HTTPServer.Handler)
	srv.Config.ErrorLog = stdlog.New(&out, "", 0)
	srv.Start()
	transport := &http.Transport{Protocols: new(http.Protocols)}
	transport.Protocols.SetUnencryptedHTTP2(true)
	_, callErr := connect.NewClient[emptypb.Empty, emptypb.Empty](&http.Client{Transport: transport}, srv.URL+procedure, opts...).
		CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
	transport.CloseIdleConnections()
	srv.Close()
	return out.String(), callErr
}

const panicMessage = "panic while handling a catalog read"

// A panic while a catalog read is handled leaves a fixed message: net/http
// would write its value and the caller's address.
func TestAPanicInACountedReadWritesNoDetail(t *testing.T) {
	const secret = "someone's catalog"
	for protocol, opts := range map[string][]connect.ClientOption{
		"connect":  nil,
		"grpc":     {connect.WithGRPC()},
		"grpc-web": {connect.WithGRPCWeb()},
	} {
		for name, tc := range map[string]struct {
			mark func(context.Context)
			full bool
		}{
			"counted":   {func(ctx context.Context) { audit.MarkCounted(ctx, false) }, false},
			"undecided": {audit.MarkUndecided, false},
			"logged":    {func(context.Context) {}, true},
		} {
			t.Run(protocol+" "+name, func(t *testing.T) {
				out, err := panicking(t, tc.mark, secret, opts...)
				require.Error(t, err)
				if tc.full {
					assert.NotContains(t, out, panicMessage)
					return
				}
				assert.NotContains(t, out, secret)
				assert.NotContains(t, out, "127.0.0.1")
				assert.Contains(t, out, panicMessage)
				assert.Equal(t, connect.CodeInternal, connect.CodeOf(err))
				assert.NotContains(t, err.Error(), secret)
				assert.Contains(t, err.Error(), "internal error")
			})
		}
	}
}

// A handler that aborts its response on purpose still does.
func TestAnAbortedCountedReadStaysAborted(t *testing.T) {
	out, err := panicking(t, func(ctx context.Context) { audit.MarkCounted(ctx, false) }, http.ErrAbortHandler)
	require.Error(t, err)
	assert.NotContains(t, err.Error(), "internal error")
	assert.NotContains(t, out, panicMessage)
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
