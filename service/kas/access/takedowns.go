package access

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/opentdf/platform/service/logger"
)

const (
	// DefaultTakedownRefresh is how often the takedown list is reloaded.
	DefaultTakedownRefresh = 30 * time.Second
	// DefaultTakedownStaleAlarm is how old the last successful load may be
	// before each failed refresh logs an error.
	DefaultTakedownStaleAlarm = 300 * time.Second
	// MinTakedownRefresh is the shortest refresh interval accepted.
	MinTakedownRefresh = time.Second

	// takedownScanTimeout bounds one full load of the list.
	takedownScanTimeout = 25 * time.Second
	// takedownFirstLoadRetry is the longest wait between attempts while the
	// list has never loaded, so the fail-closed window stays short.
	takedownFirstLoadRetry = 5 * time.Second

	errWordContentRemoved        = "content_removed"
	errWordTakedownsUnavailable  = "takedowns_unavailable"
	errWordLicensedPlaybackOnly  = "licensed_playback_only"
	errWordNoDataAttributes      = "no_data_attributes"
	errWordAlgorithmNotAllowed   = "algorithm_not_allowed"
	takedownStaleMessage         = "takedown list stale"
	takedownRefreshFailedMessage = "takedown list refresh failed"
	takedownUnreadableMessage    = "takedowns with an unreadable scope or bindings cover the whole policy uuid"
	// maxLoggedTakedowns bounds the uuids one log line names.
	maxLoggedTakedowns = 10
)

// TakedownsConfig is services.kas.takedowns. An empty Table turns the check
// off: no store is created and rewrap behaves as without it.
type TakedownsConfig struct {
	// Table is the DynamoDB table holding takedowns by policy uuid.
	Table string `mapstructure:"table" json:"table"`
	// Region is the table's AWS region; empty uses the AWS default chain.
	Region string `mapstructure:"region" json:"region"`
	// Refresh is the reload interval; 0 means DefaultTakedownRefresh.
	Refresh time.Duration `mapstructure:"refresh" json:"refresh"`
	// StaleAlarm is the age of the last successful load past which each
	// failed refresh logs an error; 0 means DefaultTakedownStaleAlarm.
	StaleAlarm time.Duration `mapstructure:"stale_alarm" json:"stale_alarm"`
}

// Enabled reports whether a table is configured.
func (c TakedownsConfig) Enabled() bool { return c.Table != "" }

// RefreshInterval is Refresh, or the default when unset.
func (c TakedownsConfig) RefreshInterval() time.Duration {
	if c.Refresh > 0 {
		return c.Refresh
	}
	return DefaultTakedownRefresh
}

// StaleAlarmAfter is StaleAlarm, or the default when unset.
func (c TakedownsConfig) StaleAlarmAfter() time.Duration {
	if c.StaleAlarm > 0 {
		return c.StaleAlarm
	}
	return DefaultTakedownStaleAlarm
}

// Validate refuses a refresh interval or stale alarm under one second
// (which also catches a unitless number, read as nanoseconds). Zero values
// mean the defaults.
func (c TakedownsConfig) Validate() error {
	if c.Refresh != 0 && c.Refresh < MinTakedownRefresh {
		return fmt.Errorf("%w: takedowns.refresh must be at least %s, got %s", ErrConfig, MinTakedownRefresh, c.Refresh)
	}
	if c.StaleAlarm != 0 && c.StaleAlarm < MinTakedownRefresh {
		return fmt.Errorf("%w: takedowns.stale_alarm must be at least %s, got %s", ErrConfig, MinTakedownRefresh, c.StaleAlarm)
	}
	if strings.TrimSpace(c.Table) != c.Table {
		return fmt.Errorf("%w: takedowns.table must not have surrounding spaces", ErrConfig)
	}
	return nil
}

// Takedown is one active takedown. Without Recording it covers every object
// whose policy has the uuid. With it, only an object whose verified policy
// binding is one of Bindings: the binding is an HMAC of the policy under the
// object's own key, so another recording reusing the uuid has a different one.
type Takedown struct {
	PolicyUUID string
	Recording  bool
	// Bindings are raw HMAC bytes, as decodePolicyBinding returns them.
	Bindings [][]byte
	// Unreadable marks an item whose scope or bindings could not be read, so
	// it covers the whole uuid though its writer may have meant less. It is
	// logged as an error on every load.
	Unreadable bool
}

// TakedownStore lists the active takedowns. A store returns the whole list or
// an error, never part of it.
type TakedownStore interface {
	ScanActive(ctx context.Context) ([]Takedown, error)
}

// TakedownList holds the latest successfully loaded takedowns by policy uuid
// and reloads them in the background.
type TakedownList struct {
	store      TakedownStore
	log        *logger.Logger
	refresh    time.Duration
	staleAlarm time.Duration
	now        func() time.Time

	set         atomic.Pointer[map[string]Takedown]
	lastSuccess atomic.Int64 // unix nanoseconds; 0 until the first load
	started     time.Time

	cancel context.CancelFunc
	done   chan struct{}
	stop   sync.Once
}

// NewTakedownList builds a list that has not loaded yet: until Refresh
// succeeds once, Check refuses every policy.
func NewTakedownList(store TakedownStore, cfg TakedownsConfig, log *logger.Logger) *TakedownList {
	return newTakedownList(store, cfg, log, time.Now)
}

func newTakedownList(store TakedownStore, cfg TakedownsConfig, log *logger.Logger, now func() time.Time) *TakedownList {
	return &TakedownList{
		store:      store,
		log:        log,
		refresh:    cfg.RefreshInterval(),
		staleAlarm: cfg.StaleAlarmAfter(),
		now:        now,
		started:    now(),
	}
}

// Check returns nil when an object of policyUUID with the verified binding may
// be released, err403 content_removed when it is taken down, and err503
// takedowns_unavailable when the list has never loaded, each with its reason
// word. policyUUID is compared lowercase; binding is the raw HMAC.
func (t *TakedownList) Check(policyUUID string, binding []byte) (string, error) {
	set := t.set.Load()
	if set == nil {
		return errWordTakedownsUnavailable, err503(errWordTakedownsUnavailable)
	}
	if td, ok := (*set)[strings.ToLower(policyUUID)]; ok && td.covers(binding) {
		return errWordContentRemoved, err403(errWordContentRemoved)
	}
	return "", nil
}

// covers reports whether the takedown applies to an object with binding.
func (t Takedown) covers(binding []byte) bool {
	if !t.Recording {
		return true
	}
	for _, b := range t.Bindings {
		if bytes.Equal(b, binding) {
			return true
		}
	}
	return false
}

// Loaded reports whether the list has loaded at least once.
func (t *TakedownList) Loaded() bool { return t.set.Load() != nil }

// Refresh loads the list once. On success the set is replaced whole; on
// failure the previous set stays and the failure is logged.
func (t *TakedownList) Refresh(ctx context.Context) error {
	scanCtx, cancel := context.WithTimeout(ctx, takedownScanTimeout)
	defer cancel()
	items, err := t.store.ScanActive(scanCtx)
	if err != nil {
		if ctx.Err() != nil {
			// Stopping: the scan was cancelled, not failed. Nothing to report.
			return err
		}
		t.logFailure(ctx, err)
		return err
	}
	set := make(map[string]Takedown, len(items))
	var unreadable []string
	skipped := 0
	example := ""
	for _, td := range items {
		if !isLowercaseHyphenatedUUID(td.PolicyUUID) {
			if skipped == 0 {
				example = td.PolicyUUID
			}
			skipped++
			continue
		}
		if td.Unreadable {
			unreadable = append(unreadable, td.PolicyUUID)
		}
		set[td.PolicyUUID] = td
	}
	if len(unreadable) > 0 {
		// Covering more than was meant is the safe reading, but it takes other
		// recordings down, so it must not pass unseen.
		t.log.ErrorContext(
			ctx, takedownUnreadableMessage,
			slog.Int("count", len(unreadable)),
			slog.Any("policy_uuids", unreadable[:min(len(unreadable), maxLoggedTakedowns)]),
		)
	}
	if skipped > 0 {
		t.log.WarnContext(
			ctx, "takedown list has malformed policy uuids; skipped",
			slog.Int("skipped", skipped),
			slog.String("example", truncate(example, 64)), //nolint:mnd // log length bound
		)
	}
	t.set.Store(&set)
	t.lastSuccess.Store(t.now().UnixNano())
	t.log.DebugContext(ctx, "takedown list loaded", slog.Int("active", len(set)))
	return nil
}

// Start loads the list in a background goroutine and reloads it every
// refresh interval until Stop or ctx is cancelled. It does not wait for the
// first load.
func (t *TakedownList) Start(ctx context.Context) {
	ctx, t.cancel = context.WithCancel(ctx)
	t.done = make(chan struct{})
	go t.run(ctx)
}

// Stop ends the background refresh and waits for it to return.
func (t *TakedownList) Stop() {
	t.stop.Do(func() {
		if t.cancel == nil {
			return
		}
		t.cancel()
		<-t.done
	})
}

func (t *TakedownList) logFailure(ctx context.Context, err error) {
	t.log.WarnContext(ctx, takedownRefreshFailedMessage, slog.Any("error", err))
	since := t.started
	if ns := t.lastSuccess.Load(); ns != 0 {
		since = time.Unix(0, ns)
	}
	if age := t.now().Sub(since); age > t.staleAlarm {
		t.log.ErrorContext(
			ctx, takedownStaleMessage,
			slog.Duration("age", age),
			slog.Bool("ever_loaded", t.Loaded()),
		)
	}
}

func (t *TakedownList) run(ctx context.Context) {
	defer close(t.done)
	for {
		_ = t.Refresh(ctx)
		wait := t.refresh
		if !t.Loaded() && wait > takedownFirstLoadRetry {
			wait = takedownFirstLoadRetry
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
	}
}

// isLowercaseHyphenatedUUID is isHyphenatedUUID with lowercase hex only, the
// form takedowns are stored in.
func isLowercaseHyphenatedUUID(s string) bool {
	return isHyphenatedUUID(s) && strings.ToLower(s) == s
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// lazyTakedownStore builds the real store on first use, so building it (which
// reads AWS configuration) happens in the background goroutine, never at
// startup, and a failure is retried on the next refresh.
type lazyTakedownStore struct {
	cfg   TakedownsConfig
	build func(ctx context.Context, cfg TakedownsConfig) (TakedownStore, error)
	mu    sync.Mutex
	store TakedownStore
}

func (l *lazyTakedownStore) ScanActive(ctx context.Context) ([]Takedown, error) {
	l.mu.Lock()
	if l.store == nil {
		s, err := l.build(ctx, l.cfg)
		if err != nil {
			l.mu.Unlock()
			return nil, err
		}
		l.store = s
	}
	s := l.store
	l.mu.Unlock()
	return s.ScanActive(ctx)
}

// errTakedownsOff is returned by StartTakedowns when no table is configured.
var errTakedownsOff = errors.New("takedowns off")

// StartTakedowns turns the takedown check on when cfg names a table: it
// builds the list, starts its background refresh and returns it. With no
// table it returns errTakedownsOff, creates nothing, and leaves rewrap as
// it was. The first load happens in the background; until it succeeds
// every key access object is refused.
func (p *Provider) StartTakedowns(ctx context.Context, cfg TakedownsConfig) (*TakedownList, error) {
	if !cfg.Enabled() {
		return nil, errTakedownsOff
	}
	store := &lazyTakedownStore{cfg: cfg, build: newTakedownStore}
	list := NewTakedownList(store, cfg, p.Logger)
	p.takedowns = list
	list.Start(ctx)
	return list, nil
}

// checkReleasable runs the release checks that need the verified policy: a
// policy reserved for the licensed media key server, one with no data
// attributes (when they are required), then the takedown list (when on).
// binding is the object's verified policy binding. It returns the reason word
// for the audit record and the per-object error, or "" and nil.
func (p *Provider) checkReleasable(policy *Policy, binding []byte) (string, error) {
	if policy.reservedForLicensedKeyServer {
		return errWordLicensedPlaybackOnly, err403(errWordLicensedPlaybackOnly)
	}
	if p.RequireDataAttributes && len(policy.Body.DataAttributes) == 0 {
		return errWordNoDataAttributes, err403(errWordNoDataAttributes)
	}
	if p.takedowns != nil {
		return p.takedowns.Check(policy.UUID.String(), binding)
	}
	return "", nil
}
