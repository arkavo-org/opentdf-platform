package logger

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	secretAccount = "5a5a5a5a-1111-4111-8111-111111111111"
	secretHash    = "deadbeefdeadbeefdeadbeefdeadbeef"
)

var secretPolicy = uuid.MustParse("77777777-2222-4222-8222-222222222222")

// serve runs handle as an RPC behind the audit interceptor and returns every
// line written at the most talkative level.
func serve(t *testing.T, handle func(ctx context.Context, l *Logger)) string {
	t.Helper()
	var buf bytes.Buffer
	opts := &slog.HandlerOptions{Level: LevelTrace, ReplaceAttr: audit.ReplaceAttrAuditLevel}
	l := &Logger{
		Logger: slog.New(NewContextHandler(slog.NewTextHandler(&buf, opts))),
		Audit:  audit.CreateAuditLogger(*slog.New(slog.NewJSONHandler(&buf, opts))),
	}
	mux := http.NewServeMux()
	mux.Handle("/test/Do", connect.NewUnaryHandler(
		"/test/Do",
		func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
			handle(audit.ContextWithActorID(ctx, secretAccount), l)
			return connect.NewResponse(&emptypb.Empty{}), nil
		},
		connect.WithInterceptors(audit.ContextServerInterceptor(l.Logger)),
		connect.WithRecover(func(context.Context, connect.Spec, http.Header, any) error { return errors.New("panicked") }),
	))
	srv := httptest.NewServer(mux)
	defer srv.Close()
	client := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+"/test/Do")
	_, _ = client.CallUnary(t.Context(), connect.NewRequest(&emptypb.Empty{}))
	return buf.String()
}

// everyLine logs at each level the way request code does.
func everyLine(ctx context.Context, l *Logger) {
	l = l.With("entity_id", secretAccount)
	for _, level := range []slog.Level{LevelTrace, slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError} {
		l.Log(
			ctx, level, "something happened",
			slog.String("hash", secretHash),
			slog.Any("error", errors.New(secretHash)),
		)
		l.WithGroup("g").Log(ctx, level, "something happened", slog.String("hash", secretHash))
	}
}

func events(ctx context.Context, l *Logger) {
	policy := audit.KasPolicy{UUID: secretPolicy}
	l.Audit.GetDecisionV2(ctx, audit.GetDecisionV2EventParams{EntityID: secretAccount, ActionName: "read"})
	l.Audit.RewrapSuccess(ctx, audit.RewrapAuditEventParams{Policy: policy})
	l.Audit.RewrapFailure(ctx, audit.RewrapAuditEventParams{Policy: policy})
}

func assertNothingNamed(t *testing.T, out string) {
	t.Helper()
	for _, s := range []string{secretAccount, secretHash, secretPolicy.String(), "request-id", "requestID", "actor"} {
		assert.NotContains(t, out, s)
	}
}

func TestACountedReadWritesNoNameAtAnyLevel(t *testing.T) {
	out := serve(t, func(ctx context.Context, l *Logger) {
		audit.MarkCounted(ctx, false)
		everyLine(ctx, l)
		events(ctx, l)
	})
	assertNothingNamed(t, out)
	assert.NotContains(t, out, "AUDIT")
	assert.Contains(t, out, `level=ERROR msg="something happened"`, "a failure still leaves its message")
	assert.NotContains(t, out, "level=INFO")
	assert.NotContains(t, out, "level=DEBUG")
}

func TestACountedReadThatPanicsWritesNoName(t *testing.T) {
	out := serve(t, func(ctx context.Context, l *Logger) {
		audit.MarkCounted(ctx, true)
		l.Audit.RewrapSuccess(ctx, audit.RewrapAuditEventParams{Policy: audit.KasPolicy{UUID: secretPolicy}})
		panic(errors.New(secretHash))
	})
	assertNothingNamed(t, out)
}

func TestRefusalsAreKeptOnlyWhenAsked(t *testing.T) {
	out := serve(t, func(ctx context.Context, l *Logger) {
		audit.MarkCounted(ctx, true)
		events(ctx, l)
	})
	assert.Contains(t, out, secretPolicy.String())
	assert.Contains(t, out, "msg=rewrap")
	assert.NotContains(t, out, "msg=decision", "the event above was a permit")
	assert.NotContains(t, out, "result=success")
}

func TestAnUndecidedRequestDoesNotNameItsCaller(t *testing.T) {
	out := serve(t, func(ctx context.Context, l *Logger) {
		audit.MarkUndecided(ctx)
		l.InfoContext(ctx, "early line")
		l.DebugContext(ctx, "the request", slog.String("body", secretHash))
	})
	assert.Contains(t, out, "early line")
	assert.NotContains(t, out, secretAccount)
	assert.NotContains(t, out, secretHash)
}

func TestARequestMarkedLoggedIsLoggedInFull(t *testing.T) {
	for name, before := range map[string]func(context.Context){
		"untouched":      func(context.Context) {},
		"undecided":      audit.MarkUndecided,
		"counted before": func(ctx context.Context) { audit.MarkCounted(ctx, false) },
	} {
		t.Run(name, func(t *testing.T) {
			out := serve(t, func(ctx context.Context, l *Logger) {
				before(ctx)
				if name != "untouched" {
					audit.MarkLogged(ctx)
				}
				everyLine(ctx, l)
				events(ctx, l)
			})
			assert.Contains(t, out, "actor-id="+secretAccount)
			assert.Contains(t, out, secretHash)
			assert.Contains(t, out, "msg=decision")
			assert.Contains(t, out, secretPolicy.String())
		})
	}
}

func TestMarksWithoutARequestDoNothing(t *testing.T) {
	audit.MarkCounted(t.Context(), false)
	audit.MarkUndecided(t.Context())
	audit.MarkLogged(t.Context())
	assert.Equal(t, audit.ReadLogged, audit.ReadModeOf(t.Context()))
}

func TestTheMarkCrossesOnlyTheInProcessConnection(t *testing.T) {
	var mode audit.ReadMode
	handler := func(ctx context.Context, _ *connect.Request[emptypb.Empty]) (*connect.Response[emptypb.Empty], error) {
		mode = audit.ReadModeOf(ctx)
		return connect.NewResponse(&emptypb.Empty{}), nil
	}
	quiet := slog.New(slog.DiscardHandler)
	mux := http.NewServeMux()
	mux.Handle("/in/Do", connect.NewUnaryHandler("/in/Do", handler,
		connect.WithInterceptors(audit.ContextServerInterceptor(quiet), audit.CountedReadServerInterceptor())))
	mux.Handle("/out/Do", connect.NewUnaryHandler("/out/Do", handler,
		connect.WithInterceptors(audit.ContextServerInterceptor(quiet))))
	srv := httptest.NewServer(mux)
	defer srv.Close()

	call := func(path string, mark func(context.Context)) audit.ReadMode {
		t.Helper()
		ctx := audit.ContextWithActorID(t.Context(), secretAccount)
		mark(ctx)
		mode = -1
		c := connect.NewClient[emptypb.Empty, emptypb.Empty](srv.Client(), srv.URL+path,
			connect.WithInterceptors(audit.CountedReadClientInterceptor()))
		_, err := c.CallUnary(ctx, connect.NewRequest(&emptypb.Empty{}))
		require.NoError(t, err)
		return mode
	}
	counted := func(ctx context.Context) { audit.MarkCounted(ctx, true) }
	assert.Equal(t, audit.ReadCounted, call("/in/Do", counted))
	assert.Equal(t, audit.ReadLogged, call("/in/Do", func(context.Context) {}))
	assert.Equal(t, audit.ReadLogged, call("/in/Do", audit.MarkUndecided))
	assert.Equal(t, audit.ReadLogged, call("/out/Do", counted), "an outside caller's header is not believed")
}
