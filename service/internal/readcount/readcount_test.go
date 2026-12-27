package readcount

import (
	"bytes"
	"encoding/json"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	creatorA = "https://arkavo.net/attr/official/value/aaaaaaaa-0000-4000-8000-000000000001"
	creatorB = "https://patreon.arkavo.com/attr/campaign/value/1234567"
)

func account(n int) string { return fmt.Sprintf("account-%02d", n) }

func allowed(creator string, n int) Read {
	return Read{Kind: KindCatalog, Result: ResultAllowed, Creator: creator, Account: account(n)}
}

// captured is the lines a counter wrote, as JSON objects.
type captured struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *captured) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *captured) text() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

func (c *captured) lines(t *testing.T) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(c.text()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal([]byte(l), &m))
		out = append(out, m)
	}
	return out
}

func newTest() (*Counter, *captured) {
	out := &captured{}
	return New(slog.New(slog.NewJSONHandler(out, nil)), slog.LevelError), out
}

func TestACreatorIsNamedFromTheFloorOfDistinctAccounts(t *testing.T) {
	c, out := newTest()
	for n := range Floor {
		c.Record(allowed(creatorA, n))
	}
	c.Record(allowed(creatorA, 0)) // a repeat adds to the count
	c.Flush()

	lines := out.lines(t)
	require.Len(t, lines, 1)
	assert.Equal(t, creatorA, lines[0]["creator"])
	assert.InDelta(t, Floor+1, lines[0]["count"], 0)
}

func TestBelowTheFloorNoCreatorIsNamed(t *testing.T) {
	c, out := newTest()
	for range 50 { // one busy account is still one account
		c.Record(allowed(creatorA, 1))
	}
	for n := range Floor - 1 {
		c.Record(allowed(creatorB, n))
	}
	c.Flush()

	lines := out.lines(t)
	require.Len(t, lines, 1, "one total for everything below the floor")
	assert.NotContains(t, lines[0], "creator")
	assert.InDelta(t, 50+Floor-1, lines[0]["count"], 0)
	assert.NotContains(t, out.text(), "aaaaaaaa")
	assert.NotContains(t, out.text(), "1234567")
}

func TestTheFloorIsPerResultAndReason(t *testing.T) {
	c, out := newTest()
	for n := range Floor {
		c.Record(allowed(creatorA, n))
	}
	c.Record(Read{Kind: KindCatalog, Result: ResultRefused, Reason: "not_a_member", Creator: creatorA, Account: account(1)})
	c.Flush()

	for _, l := range out.lines(t) {
		if l["result"] == ResultRefused {
			assert.NotContains(t, l, "creator", "one account's refusal must not name the creator")
			assert.Equal(t, "not_a_member", l["reason"])
		} else {
			assert.Equal(t, creatorA, l["creator"])
		}
	}
}

func TestNoLineEverHoldsAnAccount(t *testing.T) {
	c, out := newTest()
	for n := range 3 * Floor {
		c.Record(allowed(creatorA, n))
		c.Record(Read{Kind: KindKey, Result: ResultRefused, Reason: "not_a_member", Creator: creatorB, Account: account(n)})
		c.Record(Read{Kind: KindKey, Result: ResultError, Account: account(n)})
	}
	c.Flush()
	assert.NotContains(t, out.text(), "account-")
	assert.NotEmpty(t, out.text())
}

func TestAReadWithoutAnAccountNeverHelpsReachTheFloor(t *testing.T) {
	c, out := newTest()
	for range 2 * Floor {
		c.Record(Read{Kind: KindCatalog, Result: ResultAllowed, Creator: creatorA})
	}
	c.Flush()
	assert.NotContains(t, out.text(), "aaaaaaaa")
}

func TestAFlushStartsAgainFromNothing(t *testing.T) {
	c, out := newTest()
	for n := range Floor - 1 {
		c.Record(allowed(creatorA, n))
	}
	c.Flush()
	c.Record(allowed(creatorA, Floor))
	c.Flush()
	c.Flush() // nothing to write
	assert.NotContains(t, out.text(), "aaaaaaaa", "accounts of two hours are not added up")
	assert.Len(t, out.lines(t), 2)
}

func TestTheNumberOfNamedCreatorsIsBounded(t *testing.T) {
	c, out := newTest()
	for i := range maxCells + 10 {
		c.Record(allowed(fmt.Sprintf("%s-%d", creatorA, i), 1))
	}
	assert.LessOrEqual(t, len(c.cells), maxCells+1, "only the total without a creator may be added")
	c.Flush()
	lines := out.lines(t)
	require.Len(t, lines, 1)
	assert.InDelta(t, maxCells+10, lines[0]["count"], 0, "none is lost")
}

func TestLinesAreWrittenOnTheClockHourOnly(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		time.Sleep(17*time.Minute + 3*time.Second)
		c, out := newTest()
		stop := c.Start()
		c.Record(allowed(creatorA, 1))

		time.Sleep(42 * time.Minute)
		synctest.Wait()
		assert.Empty(t, out.text(), "nothing before the hour")

		time.Sleep(time.Minute)
		synctest.Wait()
		lines := out.lines(t)
		require.Len(t, lines, 1)
		stamp, ok := lines[0]["time"].(string)
		require.True(t, ok)
		at, err := time.Parse(time.RFC3339Nano, stamp)
		require.NoError(t, err)
		assert.Zero(t, at.Minute())
		assert.Zero(t, at.Second())

		c.Record(allowed(creatorA, 2))
		time.Sleep(time.Hour)
		synctest.Wait()
		assert.Len(t, out.lines(t), 2, "and again the next hour")

		c.Record(allowed(creatorA, 3))
		stop()
		stop() // a second call does nothing
		assert.Len(t, out.lines(t), 3, "a normal stop writes what is left")
	})
}

func TestCountsAreCompleteUnderConcurrentUse(t *testing.T) {
	c, out := newTest()
	var wg sync.WaitGroup
	for n := range 20 {
		wg.Go(func() {
			for range 100 {
				c.Record(allowed(creatorA, n))
			}
		})
	}
	for range 5 {
		c.Flush()
	}
	wg.Wait()
	c.Flush()
	total := 0.0
	for _, l := range out.lines(t) {
		count, ok := l["count"].(float64)
		require.True(t, ok)
		total += count
	}
	assert.InDelta(t, 2000, total, 0)
}

func TestANilCounterIsOff(t *testing.T) {
	var c *Counter
	assert.False(t, c.On())
	c.Record(allowed(creatorA, 1))
	c.Flush()
	c.Start()()
}

func TestAFailedReadNamesNoCreator(t *testing.T) {
	c, out := newTest()
	for n := range 2 * Floor {
		c.Record(Read{Kind: KindKey, Result: ResultError, Creator: fmt.Sprintf("%s-%d", creatorA, n%2), Account: account(n)})
	}
	assert.Len(t, c.cells, 1, "failures share one entry")
	c.Flush()
	lines := out.lines(t)
	require.Len(t, lines, 1)
	assert.NotContains(t, lines[0], "creator")
	assert.InDelta(t, 2*Floor, lines[0]["count"], 0)
}

func TestRefusedReadsLeaveRoomForTheOthers(t *testing.T) {
	c, out := newTest()
	for i := range maxCells + 10 {
		c.Record(Read{Kind: KindKey, Result: ResultRefused, Creator: fmt.Sprintf("%s-%d", creatorB, i), Account: account(1)})
	}
	for n := range Floor {
		c.Record(Read{Kind: KindKey, Result: ResultAllowed, Creator: creatorA, Account: account(n)})
		c.Record(Read{Kind: KindCatalog, Result: ResultRefused, Creator: creatorA, Account: account(n)})
	}
	c.Flush()
	named := 0
	for _, l := range out.lines(t) {
		if l["creator"] == creatorA {
			named++
		}
	}
	assert.Equal(t, 2, named)
}

func TestWhatAReadAddsIsBounded(t *testing.T) {
	c, _ := newTest()
	long := strings.Repeat("a", 1<<20)
	c.Record(Read{Kind: KindKey, Result: ResultAllowed, Creator: long, Account: long})
	for key := range c.cells {
		assert.LessOrEqual(t, len(key.creator), maxValueLen)
	}
}

func TestEveryHourHasRoomForNewCreators(t *testing.T) {
	c, out := newTest()
	for i := range maxCells {
		c.Record(allowed(fmt.Sprintf("%s-%d", creatorB, i), 1))
	}
	c.Flush()
	for n := range Floor {
		c.Record(allowed(creatorA, n))
	}
	c.Flush()
	assert.Contains(t, out.text(), creatorA)
}
