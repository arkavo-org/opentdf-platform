package authorization

import (
	"context"

	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/internal/readcount"
	"github.com/opentdf/platform/service/logger/audit"
)

// catalogRead is a decision request that is counted instead of logged. nil
// when it is logged.
type catalogRead struct {
	reads    *audit.CatalogReads
	answered bool
}

// beginCatalogRead marks ctx's request as a catalog read when a catalog server
// asks it and every question in it is one (audit.CatalogReads.AskedBy). The
// PDP counts the answers; end counts a request that got none.
func (as *Service) beginCatalogRead(ctx context.Context, actions ...*policy.Action) *catalogRead {
	reads := as.logger.Audit.CatalogReads()
	if !reads.Counts() || len(actions) == 0 {
		return nil
	}
	caller := access.CallerClientID(ctx)
	for _, action := range actions {
		if !reads.AskedBy(caller, action.GetName()) {
			return nil
		}
	}
	audit.MarkCounted(ctx, reads.LogsRefusals())
	return &catalogRead{reads: reads}
}

func (r *catalogRead) answer() {
	if r != nil {
		r.answered = true
	}
}

func (r *catalogRead) end() {
	if r != nil && !r.answered {
		r.reads.Record(readcount.Read{Kind: readcount.KindCatalog, Result: readcount.ResultError})
	}
}
