package server

import (
	"context"
	"net/http"
	"net/http/httptest"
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
	mode := audit.ReadMode(-1)
	register := func(rpc *ConnectRPC) {
		rpc.Mux.Handle(procedure, connect.NewUnaryHandler(procedure,
			func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
				mode = audit.ReadModeOf(ctx)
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
	audit.MarkCounted(counted, true)
	inside := s.ConnectRPCInProcess.Conn()
	assert.Equal(t, audit.ReadCounted, ask(counted, inside.Client, inside.Endpoint, inside.Options...))
	assert.Equal(t, audit.ReadLogged, ask(t.Context(), inside.Client, inside.Endpoint, inside.Options...))

	outside := httptest.NewServer(http.Handler(s.ConnectRPC.Mux))
	defer outside.Close()
	assert.Equal(t, audit.ReadLogged, ask(t.Context(), outside.Client(), outside.URL))
}
