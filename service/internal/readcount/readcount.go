// Package readcount counts reads that are not logged one by one. What it
// writes never names an account, and names a creator only when enough
// different accounts are behind the number.
package readcount

import (
	"cmp"
	"context"
	"crypto/sha256"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// KindCatalog is a catalog node's question whether a person may read a
	// catalog, KindKey a person's own request for catalog keys.
	KindCatalog = "catalog"
	KindKey     = "key"

	ResultAllowed = "allowed"
	ResultRefused = "refused"
	ResultError   = "error"

	// Floor is how many different accounts an hour's count needs before it
	// names a creator.
	Floor = 5

	// maxCells bounds the memory of one hour, together with maxValueLen and
	// Floor. Each kind and result that names creators has an equal share, so
	// that one can't use up another's. Reads past it are counted without a
	// creator.
	maxCells = 10_000
	maxShare = maxCells / 4

	message = "catalog reads"
)

// Read is one read to count.
type Read struct {
	Kind   string
	Result string
	// Reason is a fixed word, never text from a request.
	Reason string
	// Creator is the attribute value that names whose content was read. It is
	// ignored for an error: what a failed request names is unchecked.
	Creator string
	// Account only tells accounts apart within the hour. It is never written.
	Account string
}

type cell struct {
	kind, result, reason, creator string
}

type tally struct {
	count int
	// accounts holds the hashes of at most Floor accounts: more are not
	// needed to know that the floor is reached.
	accounts map[[sha256.Size]byte]struct{}
}

// share is the part of maxCells a cell counts against.
type share struct {
	kind, result string
}

// Counter adds reads up and writes the sums when the clock hour ends, the same
// moment for everyone. A nil Counter is off.
type Counter struct {
	logger *slog.Logger
	level  slog.Level

	mu    sync.Mutex
	cells map[cell]*tally
	// named is how many cells with a creator each share has.
	named map[share]int
}

// New returns a counter that writes to logger at level.
func New(logger *slog.Logger, level slog.Level) *Counter {
	return &Counter{logger: logger, level: level, cells: map[cell]*tally{}, named: map[share]int{}}
}

// On reports whether reads are counted rather than logged.
func (c *Counter) On() bool { return c != nil }

// Record adds one read to the current hour.
func (c *Counter) Record(r Read) {
	if c == nil {
		return
	}
	key := cell{kind: r.Kind, result: r.Result, reason: r.Reason, creator: r.Creator}
	if r.Result == ResultError || len(r.Creator) > maxValueLen {
		key.creator = ""
	}
	part := share{kind: r.Kind, result: r.Result}
	c.mu.Lock()
	defer c.mu.Unlock()
	t := c.cells[key]
	if t == nil && key.creator != "" && c.named[part] >= maxShare {
		key.creator = ""
		t = c.cells[key]
	}
	if t == nil {
		t = &tally{accounts: map[[sha256.Size]byte]struct{}{}}
		if key.creator != "" {
			// A copy, so that no request's text is kept with it.
			key.creator = strings.Clone(key.creator)
			c.named[part]++
		}
		c.cells[key] = t
	}
	t.count++
	if r.Account != "" && len(t.accounts) < Floor {
		t.accounts[sha256.Sum256([]byte(r.Account))] = struct{}{}
	}
}

// Flush writes the sums so far and starts again from nothing.
func (c *Counter) Flush() {
	if c == nil {
		return
	}
	c.mu.Lock()
	cells := c.cells
	c.cells, c.named = map[cell]*tally{}, map[share]int{}
	c.mu.Unlock()

	sums := map[cell]int{}
	for key, t := range cells {
		if len(t.accounts) < Floor {
			key.creator = ""
		}
		sums[key] += t.count
	}
	for _, key := range slices.SortedFunc(maps.Keys(sums), compareCells) {
		attrs := []slog.Attr{
			slog.String("kind", key.kind),
			slog.String("result", key.result),
			slog.Int("count", sums[key]),
		}
		if key.reason != "" {
			attrs = append(attrs, slog.String("reason", key.reason))
		}
		if key.creator != "" {
			attrs = append(attrs, slog.String("creator", key.creator))
		}
		// No request's context: a count belongs to none.
		c.logger.LogAttrs(context.Background(), c.level, message, attrs...)
	}
}

// Start writes the sums at the end of every clock hour until the returned
// function is called, which writes what is left.
func (c *Counter) Start() func() {
	if c == nil {
		return func() {}
	}
	done := make(chan struct{})
	var loop sync.WaitGroup
	loop.Go(func() {
		for {
			now := time.Now()
			timer := time.NewTimer(now.Truncate(time.Hour).Add(time.Hour).Sub(now))
			select {
			case <-timer.C:
				c.Flush()
			case <-done:
				timer.Stop()
				return
			}
		}
	})
	return sync.OnceFunc(func() {
		close(done)
		loop.Wait()
		c.Flush()
	})
}

func compareCells(a, b cell) int {
	return cmp.Or(
		cmp.Compare(a.kind, b.kind),
		cmp.Compare(a.result, b.result),
		cmp.Compare(a.reason, b.reason),
		cmp.Compare(a.creator, b.creator),
	)
}
