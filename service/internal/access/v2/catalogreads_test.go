package access

import (
	"bytes"
	"fmt"
	"log/slog"
	"testing"

	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/service/internal/chainsubject"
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
				countReads(reads, auditedActor{id: fmt.Sprint("account-", n), verified: verified, subject: chainsubject.Subject{Sub: fmt.Sprint("account-", n)}}, resources, []ResourceDecision{{Passed: true}})
			}
			reads.Flush()
			assert.Contains(t, buf.String(), `"count":6`)
			assert.Equal(t, verified, bytes.Contains(buf.Bytes(), []byte(creator)))
			assert.NotContains(t, buf.String(), "account-")
		})
	}
}

// One account may have several subjects. They count as one.
func TestSubjectsOfOneAccountCountOnce(t *testing.T) {
	const creator = "https://arkavo.net/attr/official/value/someone"
	resources := []*authzV2.Resource{{Resource: &authzV2.Resource_AttributeValues_{
		AttributeValues: &authzV2.Resource_AttributeValues{Fqns: []string{creator}},
	}}}
	for name, accountOf := range map[string]func(int) string{
		"one account":    func(int) string { return "account" },
		"in two cases":   func(n int) string { return []string{"account", "ACCOUNT"}[n%2] },
		"other accounts": func(n int) string { return fmt.Sprint("account-", n) },
		"no account":     func(int) string { return "" },
	} {
		t.Run(name, func(t *testing.T) {
			buf := &bytes.Buffer{}
			reads, err := audit.NewCatalogReads(audit.CatalogReadsConfig{Count: true, Clients: []string{"client:c"}},
				slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})))
			require.NoError(t, err)
			for n := range 6 {
				sub := fmt.Sprint("sub-", n)
				actor := auditedActor{id: sub, verified: true, subject: chainsubject.Subject{ActorID: sub, Sub: sub, AccountID: accountOf(n)}}
				countReads(reads, actor, resources, []ResourceDecision{{Passed: true}})
			}
			reads.Flush()
			named := name == "other accounts" || name == "no account"
			assert.Equal(t, named, bytes.Contains(buf.Bytes(), []byte(creator)))
		})
	}
}
