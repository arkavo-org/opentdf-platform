package kas

import (
	"context"
	"testing"

	"github.com/opentdf/platform/service/kas/access"
	"github.com/stretchr/testify/assert"
)

func TestWithRewrapChecks(t *testing.T) {
	a := access.RewrapCheckFunc{CheckName: "a", Func: func(context.Context, *access.RewrapCheckRequest) error { return nil }}
	b := access.RewrapCheckFunc{CheckName: "b", Func: func(context.Context, *access.RewrapCheckRequest) error { return nil }}
	p := new(access.Provider)
	WithRewrapChecks(a)(p)
	WithRewrapChecks(b)(p)
	WithRewrapChecks()(p)
	if assert.Len(t, p.RewrapChecks, 2) {
		assert.Equal(t, "a", p.RewrapChecks[0].Name())
		assert.Equal(t, "b", p.RewrapChecks[1].Name())
	}
	assert.NotNil(t, NewRegistration(WithRewrapChecks(a)))
}
