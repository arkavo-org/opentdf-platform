package access

import (
	"context"
	"errors"
	"log/slog"
	"net/http"

	"connectrpc.com/connect"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
)

// DefaultMaxMLKEMKAOsPerRequest is the default cap on mlkem-wrapped key access
// objects in one rewrap request. See KASConfig.MaxMLKEMKAOsPerRequest.
const DefaultMaxMLKEMKAOsPerRequest = 128

// RewrapCheck is a check the KAS runs on every rewrap request after the caller
// is authenticated and before any key access object is unwrapped, so before
// any KMS call. It sees who is asking and for what, and can refuse the whole
// request. Use it for checks such as exfiltration volume, fraud signals or
// per-caller rate limits.
//
// Checks run in the order they were registered, and the first error stops the
// request; nothing is unwrapped. To refuse with a particular status, return a
// *connect.Error (for example RefuseRewrap, or connect.CodeResourceExhausted
// for a rate limit); its code and message go back to the caller as they are.
// Any other error fails the request closed with a generic internal error, so a
// check whose own backend is down refuses rather than lets the request through.
//
// A check must not modify the request it is given, and must be safe for
// concurrent use: the KAS calls it from every request handler.
type RewrapCheck interface {
	// Name identifies the check in logs.
	Name() string
	// CheckRewrap returns nil to let the request go on.
	CheckRewrap(ctx context.Context, req *RewrapCheckRequest) error
}

// RewrapCheckRequest is what a RewrapCheck sees of one rewrap request.
type RewrapCheckRequest struct {
	// EntityID is the verified access token's sub.
	EntityID string
	// ClientID is the access token's client id, when it has one.
	ClientID string
	// ClientPublicKey is the PEM key the rewrapped keys would be encrypted to.
	ClientPublicKey string
	// Requests are the policies and key access objects asked for. Read only.
	Requests []*kaspb.UnsignedRewrapRequest_WithPolicyRequest
	// KeyAccessObjects counts the key access objects across all Requests.
	KeyAccessObjects int
	// MLKEMKeyAccessObjects counts those of type mlkem-wrapped, each of which
	// costs a KMS call when the key is held in AWS KMS.
	MLKEMKeyAccessObjects int
	// Peer is the network address of the caller, as the server saw it.
	Peer string
	// Header is a copy of the request's HTTP headers.
	Header http.Header
}

// RewrapCheckFunc adapts a function to RewrapCheck.
type RewrapCheckFunc struct {
	CheckName string
	Func      func(ctx context.Context, req *RewrapCheckRequest) error
}

func (f RewrapCheckFunc) Name() string { return f.CheckName }

func (f RewrapCheckFunc) CheckRewrap(ctx context.Context, req *RewrapCheckRequest) error {
	return f.Func(ctx, req)
}

// RefuseRewrap is the error a RewrapCheck returns to refuse a request. The
// caller gets a permission-denied "forbidden", as for an access denial; reason
// is only logged.
func RefuseRewrap(reason string) error {
	return &rewrapRefusalError{reason: reason}
}

type rewrapRefusalError struct{ reason string }

func (r *rewrapRefusalError) Error() string { return "rewrap refused: " + r.reason }

// maxMLKEMKAOs is the configured cap, or the default when none is set.
func (p *Provider) maxMLKEMKAOs() int {
	if p.MaxMLKEMKAOsPerRequest > 0 {
		return p.MaxMLKEMKAOsPerRequest
	}
	return DefaultMaxMLKEMKAOsPerRequest
}

func countKAOs(requests []*kaspb.UnsignedRewrapRequest_WithPolicyRequest) int {
	n := 0
	for _, req := range requests {
		n += len(req.GetKeyAccessObjects())
	}
	return n
}

func newRewrapCheckRequest(info *entityInfo, clientPublicKey string, requests []*kaspb.UnsignedRewrapRequest_WithPolicyRequest, peer string, header http.Header) *RewrapCheckRequest {
	return &RewrapCheckRequest{
		EntityID:              info.EntityID,
		ClientID:              info.ClientID,
		ClientPublicKey:       clientPublicKey,
		Requests:              requests,
		KeyAccessObjects:      countKAOs(requests),
		MLKEMKeyAccessObjects: countMLKEMKAOs(requests),
		Peer:                  peer,
		Header:                header.Clone(),
	}
}

// runRewrapChecks runs p.RewrapChecks in order and returns the error to send
// back for the first one that refuses, or nil.
func (p *Provider) runRewrapChecks(ctx context.Context, req *RewrapCheckRequest) error {
	for _, check := range p.RewrapChecks {
		err := check.CheckRewrap(ctx, req)
		if err == nil {
			continue
		}
		name := check.Name()
		var refusal *rewrapRefusalError
		var cerr *connect.Error
		switch {
		case errors.As(err, &refusal):
			p.Logger.WarnContext(ctx,
				"rewrap refused by check",
				slog.String("check", name),
				slog.String("reason", refusal.reason),
				slog.String("entity_id", req.EntityID),
			)
			return err403("forbidden")
		case errors.As(err, &cerr):
			p.Logger.WarnContext(ctx,
				"rewrap refused by check",
				slog.String("check", name),
				slog.String("code", cerr.Code().String()),
				slog.String("entity_id", req.EntityID),
				slog.Any("error", err),
			)
			return cerr
		default:
			p.Logger.ErrorContext(ctx,
				"rewrap check failed",
				slog.String("check", name),
				slog.String("entity_id", req.EntityID),
				slog.Any("error", err),
			)
			return err500("rewrap check failed")
		}
	}
	return nil
}
