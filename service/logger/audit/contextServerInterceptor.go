package audit

import (
	"context"
	"log/slog"
	"net/http"

	"connectrpc.com/connect"
	"github.com/google/uuid"
	sdkAudit "github.com/opentdf/platform/sdk/audit"
)

// ContextServerInterceptor allows audit events to track request state.
// This is required for audit logging.
func ContextServerInterceptor(logger *slog.Logger) connect.UnaryInterceptorFunc {
	interceptor := func(next connect.UnaryFunc) connect.UnaryFunc {
		return connect.UnaryFunc(func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			// Get metadata from the context
			headers := req.Header()

			// Add request ID from existing header or create a new one
			var requestID uuid.UUID
			var err error

			requestIDFromMetadata := headers[http.CanonicalHeaderKey(sdkAudit.RequestIDHeaderKey.String())]
			if len(requestIDFromMetadata) > 0 {
				requestID, err = uuid.Parse(requestIDFromMetadata[0])
				if err != nil {
					requestID = uuid.New()
				}
			} else {
				requestID = uuid.New()
			}
			// The caller's address and user agent are deliberately not read, so
			// no audit event or log line carries them.
			tx := auditTransaction{
				ContextData: ContextData{
					RequestID: requestID,
					UserAgent: "",
					RequestIP: "",
					ActorID:   "",
				},
				events: make([]pendingEvent, 0),
			}
			// The actor is the one authentication, which runs first, verified;
			// a caller's word for it is not read.
			if authenticated, ok := ctx.Value(contextKey{}).(*auditTransaction); ok {
				tx.ActorID = authenticated.ActorID
			}
			ctx = context.WithValue(ctx, contextKey{}, &tx)
			// Outgoing SDK calls made while handling this request (the PDP's
			// to ERS over IPC) carry the id, so their transactions share it.
			ctx = context.WithValue(ctx, sdkAudit.RequestIDContextKey, requestID)

			defer func() {
				if r := recover(); r != nil {
					if err, ok := r.(error); ok {
						tx.logClose(ctx, logger, false, err)
					} else {
						tx.logClose(ctx, logger, false, nil)
					}
					panic(r)
				}
				tx.logClose(ctx, logger, true, nil)
			}()

			return next(ctx, req)
		})
	}

	return connect.UnaryInterceptorFunc(interceptor)
}
