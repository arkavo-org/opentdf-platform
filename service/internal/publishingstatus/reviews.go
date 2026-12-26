package publishingstatus

import (
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/opentdf/platform/service/internal/servicetoken"
)

const (
	reviewsPath = "/moderation/v1/review-access"
	// maxReviewValues bounds one answer. arks lists only reports a moderator
	// is reviewing, so more than this is a fault.
	maxReviewValues = 4096
)

// reviewGrantMargin is how long an answer outlives its last reuse. The
// resolver judges a grant's expiry to the whole second, a moment after the
// lookup, so an answer handed out just before its own end would grant nothing.
const reviewGrantMargin = 2 * time.Second

// reviewCache is the last answer to OpenReviews, reused for CacheTTL.
type reviewCache struct {
	mu    sync.Mutex
	open  map[string]string
	reuse time.Time
	until time.Time
	// asked numbers the lookups in the order they started; answered is the
	// one open came from. A slow lookup never replaces a later one's answer.
	asked    uint64
	answered uint64
}

// reviewsAnswer is arks's body. attributes is a pointer so a missing list is
// distinguishable from an empty one.
type reviewsAnswer struct {
	Attributes *[]struct {
		FQN      string `json:"fqn"`
		ReportID string `json:"reportId"`
	} `json:"attributes"`
}

// OpenReviews returns the attribute value FQNs, lowercased, that a report
// under review names, each with one such report's id, and until when the
// answer may be used: CacheTTL plus reviewGrantMargin from when arks
// answered. Contract: arks GET /moderation/v1/review-access, 200
// {"attributes":[{"fqn","reportId"}]}. Any other answer is an error and is
// never cached, so nothing is granted on it.
func (c *Client) OpenReviews(ctx context.Context) (map[string]string, time.Time, error) {
	c.reviews.mu.Lock()
	now := c.now()
	if c.reviews.open != nil && now.Before(c.reviews.reuse) {
		defer c.reviews.mu.Unlock()
		return c.reviews.open, c.reviews.until, nil
	}
	c.reviews.asked++
	asked := c.reviews.asked
	c.reviews.mu.Unlock()
	a, err := c.fetchReviews(ctx, false)
	var hse *httpStatusError
	if errors.As(err, &hse) && hse.code == http.StatusUnauthorized {
		a, err = c.fetchReviews(ctx, true)
	}
	if err != nil {
		return nil, time.Time{}, err
	}
	open := make(map[string]string, len(*a.Attributes))
	for _, v := range *a.Attributes {
		if v.FQN == "" || v.ReportID == "" {
			return nil, time.Time{}, &malformedError{why: "an attribute without fqn or reportId"}
		}
		open[strings.ToLower(v.FQN)] = servicetoken.Text(v.ReportID)
	}
	now = c.now()
	reuse := now.Add(c.cacheTTL)
	until := reuse.Add(reviewGrantMargin)
	c.reviews.mu.Lock()
	if asked > c.reviews.answered {
		c.reviews.open, c.reviews.reuse, c.reviews.until, c.reviews.answered = open, reuse, until, asked
	}
	c.reviews.mu.Unlock()
	return open, until, nil
}

func (c *Client) fetchReviews(ctx context.Context, freshToken bool) (reviewsAnswer, error) {
	var a reviewsAnswer
	if err := c.get(ctx, reviewsPath, "review access read", freshToken, &a); err != nil {
		return reviewsAnswer{}, err
	}
	if a.Attributes == nil {
		return reviewsAnswer{}, &malformedError{why: "no attributes list"}
	}
	if len(*a.Attributes) > maxReviewValues {
		return reviewsAnswer{}, &malformedError{why: "too many attributes"}
	}
	return a, nil
}
