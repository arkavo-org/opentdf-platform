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
	reads   *audit.CatalogReads
	account string
	// creators is the creator of each policy, by the request's policy ID.
	creators map[string]string
	ended    bool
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
	return &catalogRead{reads: reads, account: account, creators: creators}
}

// end counts the request by its results. Only the first call counts, so a
// deferred end(ctx, nil) counts a request that failed on the way as an error.
func (r *catalogRead) end(ctx context.Context, results policyKAOResults) {
	if r == nil || r.ended {
		return
	}
	r.ended = true
	// A release check may have found that it is no catalog read.
	if audit.ReadModeOf(ctx) != audit.ReadCounted {
		return
	}
	type outcome struct{ creator, result string }
	seen := map[outcome]bool{}
	for policyID, creator := range r.creators {
		o := outcome{creator: creator, result: readResult(results[policyID])}
		if seen[o] {
			continue
		}
		seen[o] = true
		r.reads.Record(readcount.Read{
			Kind: readcount.KindKey, Result: o.result, Creator: o.creator, Account: r.account,
		})
	}
}

// readResult sums up a policy's key access objects: allowed when any key was
// released, else refused when access was.
func readResult(kaos map[string]kaoResult) string {
	result := readcount.ResultError
	for _, kao := range kaos {
		switch {
		case kao.Error == nil && kao.Encapped != nil:
			return readcount.ResultAllowed
		case connect.CodeOf(kao.Error) == connect.CodePermissionDenied:
			result = readcount.ResultRefused
		}
	}
	return result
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
