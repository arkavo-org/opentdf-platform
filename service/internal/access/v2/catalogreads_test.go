package access

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Only accounts whose token was verified count towards naming a creator: any
// caller can make up the others.
func TestOnlyVerifiedAccountsNameACreator(t *testing.T) {
	const creator = "https://arkavo.net/attr/official/value/someone"
	resources := []*authzV2.Resource{{Resource: &authzV2.Resource_AttributeValues_{
		AttributeValues: &authzV2.Resource_AttributeValues{Fqns: []string{creator}},
	}}}
	for _, verified := range []bool{true, false} {
		t.Run(fmt.Sprintf("verified %t", verified), func(t *testing.T) {
			buf := &bytes.Buffer{}
			reads, err := audit.NewCatalogReads(audit.CatalogReadsConfig{Count: true, Clients: []string{"client:c"}},
				slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			require.NoError(t, err)
			for n := range 6 {
				countReads(reads, auditedActor{id: fmt.Sprint("account-", n), verified: verified}, resources, []ResourceDecision{{Passed: true}})
			}
			reads.Flush()
			assert.Contains(t, buf.String(), `"count":6`)
			assert.Equal(t, verified, bytes.Contains(buf.Bytes(), []byte(creator)))
			assert.NotContains(t, buf.String(), "account-")
		})
	}
}
