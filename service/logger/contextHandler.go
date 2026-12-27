package logger

import (
	"context"
	"log/slog"

	"github.com/google/uuid"
	sdkAudit "github.com/opentdf/platform/sdk/audit"
	"github.com/opentdf/platform/service/logger/audit"
)

// ContextHandler is a custom slog.Handler that adds context attributes to log records from values set to the
// context by the RPC interceptor. It is used to enrich log records with request-specific metadata such as
// request ID, user agent, request IP, and actor ID.
//
// The lines of a counted catalog read are only their level and message, and
// only from WARN up (see audit.ReadCounted).
type ContextHandler struct {
	handler slog.Handler
	// bare is handler without the attributes and groups added since.
	bare slog.Handler
}

// NewContextHandler returns a ContextHandler that writes to handler.
func NewContextHandler(handler slog.Handler) *ContextHandler {
	return &ContextHandler{handler: handler, bare: handler}
}

// Handle overrides the default Handle method to add context values set by RPC interceptor.
func (h *ContextHandler) Handle(ctx context.Context, r slog.Record) error {
	mode := audit.ReadModeOf(ctx)
	if mode == audit.ReadCounted && r.Level < audit.LevelAudit {
		if r.Level < slog.LevelWarn {
			return nil
		}
		// An attribute or error text may name the account or the catalog.
		return h.bare.Handle(ctx, slog.NewRecord(r.Time, r.Level, r.Message, r.PC))
	}

	contextData := audit.GetAuditDataFromContext(ctx)
	if mode == audit.ReadUndecided {
		// The lines below INFO quote the request.
		if r.Level < slog.LevelInfo {
			return nil
		}
		contextData.ActorID = ""
	}

	// Only add context attributes if RequestID is present, indicating this is part of a request
	if contextData.RequestID != uuid.Nil {
		r.AddAttrs(
			slog.String(string(sdkAudit.RequestIDContextKey), contextData.RequestID.String()),
			slog.String(string(sdkAudit.UserAgentContextKey), contextData.UserAgent),
			slog.String(string(sdkAudit.RequestIPContextKey), contextData.RequestIP),
			slog.String(string(sdkAudit.ActorIDContextKey), contextData.ActorID),
		)
	}

	return h.handler.Handle(ctx, r)
}

func (h *ContextHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.handler.Enabled(ctx, level)
}

func (h *ContextHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &ContextHandler{handler: h.handler.WithAttrs(attrs), bare: h.bare}
}

func (h *ContextHandler) WithGroup(name string) slog.Handler {
	return &ContextHandler{handler: h.handler.WithGroup(name), bare: h.bare}
}
