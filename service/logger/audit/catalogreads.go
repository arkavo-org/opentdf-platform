package audit

import (
	"context"
	"errors"
	"log/slog"
	"slices"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/service/internal/readcount"
)

// CatalogReadsConfig is what the log keeps about people reading catalogs. All
// of it is off by default. See docs/catalog-read-logging.md.
type CatalogReadsConfig struct {
	// Count replaces the lines of catalog reads by hourly counts.
	Count bool `mapstructure:"count" json:"count"`
	// Clients are the catalog servers whose read questions are catalog
	// reads, as the audit log names callers ("client:catalog-node").
	Clients []string `mapstructure:"clients" json:"clients"`
	// LogRefusals writes refused catalog reads in full again, with the
	// account. It affects privacy: for the length of an investigation.
	LogRefusals bool `mapstructure:"log_refusals" json:"log_refusals"`
	// OmitEntitlementsFor are the callers whose permitted decisions are
	// logged without the list of what the person holds.
	OmitEntitlementsFor []string `mapstructure:"omit_entitlements_for" json:"omit_entitlements_for"`
}

var (
	errNoCatalogClients = errors.New("logger.catalog_reads: count needs clients")
	errClientsNoCount   = errors.New("logger.catalog_reads: clients without count")
	errNothingToRefuse  = errors.New("logger.catalog_reads: log_refusals needs count")
	errEmptyClient      = errors.New("logger.catalog_reads: empty client name")
)

// CatalogReads is a CatalogReadsConfig in use. A nil CatalogReads logs
// everything.
type CatalogReads struct {
	cfg     CatalogReadsConfig
	counter *readcount.Counter
}

// NewCatalogReads checks cfg and returns what applies it, writing counts to
// logger. One is shared by the whole process, so that each count is written
// once and its floor sees every account.
func NewCatalogReads(cfg CatalogReadsConfig, logger *slog.Logger) (*CatalogReads, error) {
	switch {
	case cfg.Count && len(cfg.Clients) == 0:
		return nil, errNoCatalogClients
	case cfg.LogRefusals && !cfg.Count:
		return nil, errNothingToRefuse
	case len(cfg.Clients) > 0 && !cfg.Count:
		return nil, errClientsNoCount
	case slices.Contains(cfg.Clients, "") || slices.Contains(cfg.OmitEntitlementsFor, ""):
		return nil, errEmptyClient
	}
	r := &CatalogReads{cfg: cfg}
	if cfg.Count {
		r.counter = readcount.New(logger, LevelAudit)
	}
	return r, nil
}

// Start writes the counts on every clock hour until the returned function is
// called, which writes what is left.
func (r *CatalogReads) Start() func() {
	if r == nil {
		return func() {}
	}
	return r.counter.Start()
}

// Config is the settings in use.
func (r *CatalogReads) Config() CatalogReadsConfig {
	if r == nil {
		return CatalogReadsConfig{}
	}
	return r.cfg
}

// Counts reports whether catalog reads are counted instead of logged.
func (r *CatalogReads) Counts() bool { return r != nil && r.counter.On() }

// AskedBy reports whether a decision question is a catalog read to count: a
// catalog server asking for the read action, whatever the resource.
func (r *CatalogReads) AskedBy(caller, action string) bool {
	return r.Counts() && action == "read" && slices.Contains(r.cfg.Clients, caller)
}

// LogsRefusals reports whether refused catalog reads are written in full.
func (r *CatalogReads) LogsRefusals() bool { return r.Counts() && r.cfg.LogRefusals }

// OmitsEntitlements reports whether caller's permitted decisions are logged
// without the person's entitlements.
func (r *CatalogReads) OmitsEntitlements(caller string) bool {
	return r != nil && slices.Contains(r.cfg.OmitEntitlementsFor, caller)
}

// Record counts one read.
func (r *CatalogReads) Record(read readcount.Read) {
	if r != nil {
		r.counter.Record(read)
	}
}

// CatalogReads is how a treats catalog reads, nil when they are logged.
func (a *Logger) CatalogReads() *CatalogReads { return a.reads }

// SetCatalogReads makes a, and the loggers later made from it, treat catalog
// reads as r says.
func (a *Logger) SetCatalogReads(r *CatalogReads) { a.reads = r }

// ReadMode is what a request's lines may say.
type ReadMode int32

const (
	// ReadLogged is every request that is not known to be a catalog read:
	// its lines are written in full.
	ReadLogged ReadMode = iota
	// ReadUndecided is a request that may turn out to be a catalog read. Its
	// lines don't name the caller yet, and those below INFO are dropped.
	ReadUndecided
	// ReadCounted is a catalog read: no audit event is written, and other
	// lines, from WARN up, are only their message.
	ReadCounted
)

// ReadModeOf is the mode of ctx's request.
func ReadModeOf(ctx context.Context) ReadMode {
	if tx := transactionOf(ctx); tx != nil {
		return ReadMode(tx.mode.Load())
	}
	return ReadLogged
}

// MarkUndecided marks ctx's request as one that may be a catalog read.
func MarkUndecided(ctx context.Context) { setMode(ctx, ReadUndecided, false) }

// MarkCounted marks ctx's request as a catalog read. With keepRefusals its
// audit events that are not successes are still written.
func MarkCounted(ctx context.Context, keepRefusals bool) { setMode(ctx, ReadCounted, keepRefusals) }

// MarkLogged marks ctx's request as one to log in full.
func MarkLogged(ctx context.Context) { setMode(ctx, ReadLogged, false) }

func setMode(ctx context.Context, mode ReadMode, keepRefusals bool) {
	if tx := transactionOf(ctx); tx != nil {
		tx.keepRefusals.Store(keepRefusals)
		tx.mode.Store(int32(mode))
	}
}

// KeepsRefusals reports whether ctx's request is a counted read whose refusals
// are still written in full.
func KeepsRefusals(ctx context.Context) bool {
	tx := transactionOf(ctx)
	return tx != nil && ReadMode(tx.mode.Load()) == ReadCounted && tx.keepRefusals.Load()
}

// CatalogKeyRequestFailed writes who sent a counted request that failed for a
// reason of its own, not what it asked for. reason is a fixed word.
func (a *Logger) CatalogKeyRequestFailed(ctx context.Context, reason string) {
	a.logger.LogAttrs(
		ctx, LevelAudit, "catalog key request failed",
		slog.String("account", GetAuditDataFromContext(ctx).ActorID),
		slog.String("reason", reason),
	)
}

func transactionOf(ctx context.Context) *auditTransaction {
	tx, _ := ctx.Value(contextKey{}).(*auditTransaction)
	return tx
}

// writes reports whether tx's event is written when the request ends.
func (tx *auditTransaction) writes(event *EventObject) bool {
	if ReadMode(tx.mode.Load()) != ReadCounted {
		return true
	}
	return tx.keepRefusals.Load() && event.Action.Result != ActionResultSuccess
}

// countedReadHeader tells the in-process server that a call is part of a
// counted read. The public server never reads it.
const countedReadHeader = "X-Counted-Read"

// The header's values: whether refusals are still written.
const (
	countedReadOnly         = "1"
	countedReadKeepRefusals = "refusals"
)

// CountedReadClientInterceptor passes the mark of a counted read on to the
// in-process server.
func CountedReadClientInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if req.Spec().IsClient && ReadModeOf(ctx) == ReadCounted {
				value := countedReadOnly
				if KeepsRefusals(ctx) {
					value = countedReadKeepRefusals
				}
				req.Header().Set(countedReadHeader, value)
			}
			return next(ctx, req)
		}
	}
}

// CountedReadServerInterceptor takes the mark over. Only for the in-process
// server, after ContextServerInterceptor: whoever can set the header keeps
// their request out of the log.
func CountedReadServerInterceptor() connect.UnaryInterceptorFunc {
	return func(next connect.UnaryFunc) connect.UnaryFunc {
		return func(ctx context.Context, req connect.AnyRequest) (connect.AnyResponse, error) {
			if mark := req.Header().Get(countedReadHeader); mark != "" {
				MarkCounted(ctx, mark == countedReadKeepRefusals)
			}
			return next(ctx, req)
		}
	}
}

// Flush writes the counts so far.
func (r *CatalogReads) Flush() {
	if r != nil {
		r.counter.Flush()
	}
}
