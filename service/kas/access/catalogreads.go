package access

import (
	"context"
	"encoding/base64"
	"encoding/json"

	"connectrpc.com/connect"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"github.com/opentdf/platform/service/internal/readcount"
	"github.com/opentdf/platform/service/logger/audit"
)

// catalogRead is one person's opening of catalogs, to be counted once per
// creator and result. nil when the request is logged instead.
type catalogRead struct {
	log *audit.Logger
	// account only tells readers apart.
	account string
	// creators is the creator of each policy, by the request's policy ID.
	creators        map[string]string
	ended, reported bool
}

// beginCatalogRead decides whether a request is counted or logged. It is
// counted when every policy in it is a catalog's (isCatalogPolicy) and every
// key is wrapped with ML-KEM, as all catalogs' are: older recordings are not,
// and some of their policies look the same. One exception and the whole
// request is logged.
func (p *Provider) beginCatalogRead(ctx context.Context, requests []*kaspb.UnsignedRewrapRequest_WithPolicyRequest, account string) *catalogRead {
	reads := p.Logger.Audit.CatalogReads()
	if !reads.Counts() {
		return nil
	}
	creators := make(map[string]string, len(requests))
	for _, req := range requests {
		creator, ok := isCatalogPolicy(req.GetPolicy().GetBody())
		if !ok || !onlyMLKEM(req) {
			audit.MarkLogged(ctx)
			return nil
		}
		creators[req.GetPolicy().GetId()] = creator
	}
	if len(creators) == 0 {
		audit.MarkLogged(ctx)
		return nil
	}
	audit.MarkCounted(ctx, reads.LogsRefusals())
	return &catalogRead{log: p.Logger.Audit, account: account, creators: creators}
}

// Why a counted request failed, as the log says it.
const (
	failedInvalid = "invalid request"
	failedCheck   = "refused by a check"
)

// reasonTakenDown is a count's reason for content that was taken down.
const reasonTakenDown = "taken down"

// failed writes who sent a request that failed for a reason of its own. The
// policies in it are unchecked, so nothing about them is written.
func (r *catalogRead) failed(ctx context.Context, reason string) {
	if r == nil || r.reported {
		return
	}
	r.reported = true
	r.log.CatalogKeyRequestFailed(ctx, reason)
}

// end counts the request by its results. Only the first call counts, so a
// deferred end(ctx, nil) counts a request that failed on the way as an error.
func (r *catalogRead) end(ctx context.Context, results policyKAOResults) {
	if r == nil || r.ended {
		return
	}
	r.ended = true
	seen := map[readcount.Read]bool{}
	for policyID, creator := range r.creators {
		if results != nil && isInvalid(results[policyID]) {
			r.failed(ctx, failedInvalid)
		}
		read := readcount.Read{Kind: readcount.KindKey, Creator: creator, Account: r.account}
		read.Result, read.Reason = readResult(results[policyID])
		if read.Result == readcount.ResultError {
			// The policy may not be the one its key is bound to.
			read.Creator = ""
		}
		if !seen[read] {
			seen[read] = true
			r.log.CatalogReads().Record(read)
		}
	}
}

// invalid reports whether the request itself is at fault for the result.
func (r kaoResult) invalid() bool {
	return r.WasInvalid || (r.Error != nil && connect.CodeOf(r.Error) == connect.CodeInvalidArgument)
}

// isInvalid reports whether the request is at fault for a policy's missing
// keys: one was refused as invalid, or the policy could not be handled at all.
func isInvalid(kaos map[string]kaoResult) bool {
	for _, kao := range kaos {
		if kao.invalid() {
			return true
		}
	}
	return len(kaos) == 0
}

// readResult sums up a policy's key access objects: allowed when any key was
// released, else refused when access was, and why when that is known.
func readResult(kaos map[string]kaoResult) (string, string) {
	result, reason := readcount.ResultError, ""
	for _, kao := range kaos {
		switch {
		case kao.Error == nil && kao.Encapped != nil:
			return readcount.ResultAllowed, ""
		case kao.TakenDown:
			result, reason = readcount.ResultRefused, reasonTakenDown
		case connect.CodeOf(kao.Error) == connect.CodePermissionDenied:
			result = readcount.ResultRefused
		}
	}
	return result, reason
}

// keyTypeMLKEM is a key access object's type when its key is wrapped with
// ML-KEM.
const keyTypeMLKEM = "mlkem-wrapped"

// onlyMLKEM reports whether req has keys and all are wrapped with ML-KEM.
func onlyMLKEM(req *kaspb.UnsignedRewrapRequest_WithPolicyRequest) bool {
	kaos := req.GetKeyAccessObjects()
	for _, kao := range kaos {
		if kao.GetKeyAccessObject().GetKeyType() != keyTypeMLKEM {
			return false
		}
	}
	return len(kaos) > 0
}

// isCatalogPolicy reports whether a request's policy body is that of a
// catalog's envelope or entry, and whose. Those policies have a uuid and a
// body and nothing else, name no one in dissem, and have at least one
// attribute that says who may see the content and none but those and content
// categories. A recording has further top-level members. Anything else, or
// anything unreadable, is taken for a recording, whose requests are always
// logged.
func isCatalogPolicy(body string) (string, bool) {
	policy, err := decodePolicy(body)
	if err != nil || len(policy.Body.Dissem) > 0 || len(policy.Body.DataAttributes) == 0 {
		return "", false
	}
	raw, err := base64.StdEncoding.DecodeString(body)
	if err != nil {
		return "", false
	}
	var top struct {
		Body json.RawMessage `json:"body"`
	}
	var inner struct {
		DataAttributes []json.RawMessage `json:"dataAttributes"`
	}
	if !onlyMembers(raw, "uuid", "body") || json.Unmarshal(raw, &top) != nil ||
		!onlyMembers(top.Body, "dataAttributes", "dissem") || json.Unmarshal(top.Body, &inner) != nil {
		return "", false
	}
	for _, attr := range inner.DataAttributes {
		if !onlyMembers(attr, "attribute", "displayName", "isDefault", "pubKey", "kasUrl", "tdf_spec_version") {
			return "", false
		}
	}
	values := make([]string, len(policy.Body.DataAttributes))
	for i, attr := range policy.Body.DataAttributes {
		if !readcount.Audience(attr.URI) && !readcount.Category(attr.URI) {
			return "", false
		}
		values[i] = attr.URI
	}
	creator := readcount.Creator(values)
	return creator, creator != ""
}

// onlyMembers reports whether raw is a JSON object with no member but names,
// spelled exactly so.
func onlyMembers(raw []byte, names ...string) bool {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || object == nil {
		return false
	}
	for _, n := range names {
		delete(object, n)
	}
	return len(object) == 0
}
