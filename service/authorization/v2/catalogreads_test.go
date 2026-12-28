package authorization

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"connectrpc.com/connect"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/entity"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/opentdf/platform/service/internal/chainsubject"
	"github.com/opentdf/platform/service/internal/denyreason"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	ctxAuth "github.com/opentdf/platform/service/pkg/auth"
	"github.com/opentdf/platform/service/policy/filestore"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
	"google.golang.org/grpc/metadata"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	nodeClient  = "client:catalog-node"
	videoClient = "client:arks-media"
	readerID    = "5a5a5a5a-1111-4111-8111-111111111111"
	catalogHash = "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
	heldValue   = "https://patreon.arkavo.com/attr/campaign/value/1234567"
	alsoHeld    = "https://patreon.arkavo.com/attr/campaign/value/7654321"
	notHeld     = "https://patreon.arkavo.com/attr/campaign/value/9999999"
)

const campaignPolicy = `
namespaces:
  - name: patreon.arkavo.com
attributes:
  - namespace: patreon.arkavo.com
    name: campaign
    rule: anyOf
    values: []
`

// readerERS answers every question with one verified person who holds
// heldValue and alsoHeld.
type readerERS struct {
	sdkconnect.EntityResolutionServiceClientV2
	err    error
	panics bool
	mode   audit.ReadMode
}

func (e *readerERS) ResolveEntities(ctx context.Context, _ *entityresolutionV2.ResolveEntitiesRequest) (*entityresolutionV2.ResolveEntitiesResponse, error) {
	e.mode = audit.ReadModeOf(ctx)
	if e.panics {
		panic(errors.New(readerID))
	}
	if e.err != nil {
		return nil, e.err
	}
	props, err := structpb.NewStruct(map[string]any{
		chainsubject.PropKey: chainsubject.Subject{
			ActorID: "composite-subject-" + readerID, Sub: readerID, AccountID: readerID, Issuer: "https://identity.test",
		}.Props(),
		denyreason.PropKey: denyreason.Notes{Person: true}.Props(),
	})
	if err != nil {
		return nil, err
	}
	return &entityresolutionV2.ResolveEntitiesResponse{EntityRepresentations: []*entityresolutionV2.EntityRepresentation{{
		OriginalId:      "e0",
		AdditionalProps: []*structpb.Struct{props},
		DirectEntitlements: []*entityresolutionV2.DirectEntitlement{
			{AttributeValueFqn: heldValue, Actions: []string{"read", "publish"}},
			{AttributeValueFqn: alsoHeld, Actions: []string{"read"}},
		},
	}}}, nil
}

type countingAuthz struct {
	*Service
	ers    *readerERS
	buf    *bytes.Buffer
	counts *audit.CatalogReads
}

func newCountingAuthz(t *testing.T, cfg audit.CatalogReadsConfig) *countingAuthz {
	t.Helper()
	path := filepath.Join(t.TempDir(), "policy.yaml")
	require.NoError(t, os.WriteFile(path, []byte(campaignPolicy), 0o600))
	store, err := filestore.NewStoreFromFile(path)
	require.NoError(t, err)

	buf := &bytes.Buffer{}
	base := slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: logger.LevelTrace, ReplaceAttr: audit.ReplaceAttrAuditLevel})
	log := &logger.Logger{Logger: slog.New(logger.NewContextHandler(base)), Audit: audit.CreateAuditLogger(*slog.New(base))}
	counts, err := audit.NewCatalogReads(cfg, slog.New(base))
	require.NoError(t, err)
	log.Audit.SetCatalogReads(counts)

	ers := &readerERS{}
	return &countingAuthz{
		Service: &Service{
			sdk:    &otdf.SDK{EntityResolutionV2: ers},
			config: &Config{AllowDirectEntitlements: true},
			logger: log.With("namespace", "authorization"),
			Tracer: noop.NewTracerProvider().Tracer(""),
			cache:  store,
		},
		ers: ers, buf: buf, counts: counts,
	}
}

// ask runs a handler for caller the way the server does and returns the lines
// written for it, then the counts.
func (a *countingAuthz) ask(t *testing.T, caller string, do func(ctx context.Context) error) (string, []map[string]any) {
	t.Helper()
	a.buf.Reset()
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs(ctxAuth.ClientIDKey, caller))
	ctx = audit.ContextWithActorID(ctx, caller)
	next := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		return connect.NewResponse(&authzV2.GetDecisionResponse{}), do(ctx)
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = audit.ContextServerInterceptor(a.logger.Logger)(next)(ctx, connect.NewRequest(&authzV2.GetDecisionRequest{}))
	}()
	lines := a.buf.String()
	a.buf.Reset()
	a.counts.Flush()
	assert.NotContains(t, a.buf.String(), readerID)
	assert.NotContains(t, a.buf.String(), "1234567")
	var counts []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(a.buf.String()), "\n") {
		if l != "" {
			var m map[string]any
			require.NoError(t, json.Unmarshal([]byte(l), &m))
			counts = append(counts, m)
		}
	}
	return lines, counts
}

func question(action string, values ...string) (*authzV2.EntityIdentifier, *policy.Action, []*authzV2.Resource) {
	id := &authzV2.EntityIdentifier{Identifier: &authzV2.EntityIdentifier_EntityChain{EntityChain: &entity.EntityChain{
		EphemeralId: "chain", Entities: []*entity.Entity{{EphemeralId: "e0", Category: entity.Entity_CATEGORY_SUBJECT}},
	}}}
	return id, &policy.Action{Name: action}, []*authzV2.Resource{{EphemeralId: catalogHash, Resource: &authzV2.Resource_AttributeValues_{
		AttributeValues: &authzV2.Resource_AttributeValues{Fqns: values},
	}}}
}

// routes are the three ways to ask for a decision.
func (a *countingAuthz) routes(action, value string) map[string]func(context.Context) error {
	id, act, res := question(action, value)
	multi := &authzV2.GetDecisionMultiResourceRequest{EntityIdentifier: id, Action: act, Resources: res}
	return map[string]func(context.Context) error{
		"one": func(ctx context.Context) error {
			_, err := a.GetDecision(ctx, connect.NewRequest(&authzV2.GetDecisionRequest{EntityIdentifier: id, Action: act, Resource: res[0]}))
			return err
		},
		"many": func(ctx context.Context) error {
			_, err := a.GetDecisionMultiResource(ctx, connect.NewRequest(multi))
			return err
		},
		"bulk": func(ctx context.Context) error {
			_, err := a.GetDecisionBulk(ctx, connect.NewRequest(&authzV2.GetDecisionBulkRequest{DecisionRequests: []*authzV2.GetDecisionMultiResourceRequest{multi}}))
			return err
		},
	}
}

func countingNode() audit.CatalogReadsConfig {
	return audit.CatalogReadsConfig{Count: true, Clients: []string{nodeClient}}
}

func assertCatalogUnnamed(t *testing.T, lines string) {
	t.Helper()
	for _, s := range []string{readerID, catalogHash, "1234567", "7654321", "9999999", `"e0"`, "AUDIT"} {
		assert.NotContains(t, lines, s)
	}
}

func TestACatalogServersReadQuestionIsCounted(t *testing.T) {
	for route := range newCountingAuthz(t, countingNode()).routes("read", heldValue) {
		for outcome, tc := range map[string]struct {
			value  string
			set    func(*readerERS)
			result string
		}{
			"allowed": {heldValue, func(*readerERS) {}, "allowed"},
			"refused": {notHeld, func(*readerERS) {}, "refused"},
			"error":   {heldValue, func(e *readerERS) { e.err = errors.New("no answer for " + readerID) }, "error"},
			"panic":   {heldValue, func(e *readerERS) { e.panics = true }, "error"},
		} {
			t.Run(route+" "+outcome, func(t *testing.T) {
				a := newCountingAuthz(t, countingNode())
				tc.set(a.ers)
				lines, counts := a.ask(t, nodeClient, a.routes("read", tc.value)[route])
				assertCatalogUnnamed(t, lines)
				assert.Equal(t, audit.ReadCounted, a.ers.mode, "the resolver is told")
				require.Len(t, counts, 1)
				assert.Equal(t, "catalog", counts[0]["kind"])
				assert.Equal(t, tc.result, counts[0]["result"])
				assert.InDelta(t, 1, counts[0]["count"], 0)
			})
		}
	}
}

func TestOtherQuestionsStayLogged(t *testing.T) {
	for name, tc := range map[string]struct{ caller, action string }{
		"the catalog server publishing": {nodeClient, "publish"},
		"the video key server":          {videoClient, "read"},
		"a person about themselves":     {readerID, "read"},
	} {
		for route := range newCountingAuthz(t, countingNode()).routes("read", heldValue) {
			t.Run(name+" "+route, func(t *testing.T) {
				a := newCountingAuthz(t, countingNode())
				lines, counts := a.ask(t, tc.caller, a.routes(tc.action, heldValue)[route])
				assert.Contains(t, lines, "AUDIT")
				assert.Contains(t, lines, readerID)
				assert.Contains(t, lines, catalogHash)
				assert.NotContains(t, auditLines(lines), "entitlements")
				assert.Empty(t, counts)
			})
		}
	}
}

func TestABulkRequestWithAnotherActionIsLogged(t *testing.T) {
	a := newCountingAuthz(t, countingNode())
	var parts []*authzV2.GetDecisionMultiResourceRequest
	for _, action := range []string{"read", "publish"} {
		id, act, res := question(action, heldValue)
		parts = append(parts, &authzV2.GetDecisionMultiResourceRequest{EntityIdentifier: id, Action: act, Resources: res})
	}
	lines, counts := a.ask(t, nodeClient, func(ctx context.Context) error {
		_, err := a.GetDecisionBulk(ctx, connect.NewRequest(&authzV2.GetDecisionBulkRequest{DecisionRequests: parts}))
		return err
	})
	assert.Equal(t, 2, strings.Count(lines, `"level":"AUDIT"`))
	assert.Empty(t, counts)
}

func TestAQuestionAskedForACountedKeyRequestIsNotCountedTwice(t *testing.T) {
	a := newCountingAuthz(t, countingNode())
	lines, counts := a.ask(t, readerID, func(ctx context.Context) error {
		audit.MarkCounted(ctx, false) // as the in-process server does
		return a.routes("read", heldValue)["one"](ctx)
	})
	assertCatalogUnnamed(t, lines)
	assert.Empty(t, counts)
}

func TestRefusedCatalogReadsAreLoggedOnlyWhenAsked(t *testing.T) {
	cfg := countingNode()
	cfg.LogRefusals = true
	a := newCountingAuthz(t, cfg)

	lines, counts := a.ask(t, nodeClient, a.routes("read", heldValue)["many"])
	assertCatalogUnnamed(t, lines)
	assert.Len(t, counts, 1)

	lines, counts = a.ask(t, nodeClient, a.routes("read", notHeld)["many"])
	assert.Contains(t, lines, readerID)
	assert.Contains(t, lines, catalogHash)
	assert.Len(t, counts, 1)
}

func TestADecisionLineLeavesOutWhatThePersonHolds(t *testing.T) {
	for _, caller := range []string{videoClient, nodeClient, "arkavo"} {
		for value, refused := range map[string]bool{heldValue: false, notHeld: true} {
			for _, route := range []string{"one", "many", "bulk"} {
				t.Run(caller+" "+route, func(t *testing.T) {
					a := newCountingAuthz(t, audit.CatalogReadsConfig{})
					lines, _ := a.ask(t, caller, a.routes("read", value)[route])
					audited := auditLines(lines)
					assert.Contains(t, audited, readerID)
					assert.Contains(t, audited, catalogHash)
					assert.Contains(t, audited, value)
					assert.NotContains(t, audited, alsoHeld)
					assert.NotContains(t, audited, "entitlements")
					if refused {
						assert.NotContains(t, audited, heldValue)
						assert.Contains(t, audited, `"attribute_value":"`+notHeld, "what was missing")
						assert.Contains(t, audited, `"deny_reason":"patreon_membership"`)
					} else {
						assert.NotContains(t, audited, "deny_reason")
					}
				})
			}
		}
	}
}

func auditLines(lines string) string {
	var out []string
	for _, l := range strings.Split(lines, "\n") {
		if strings.Contains(l, `"level":"AUDIT"`) {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
