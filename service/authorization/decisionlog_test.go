package authorization

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"connectrpc.com/connect"
	"github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/rego"
	"github.com/opentdf/platform/protocol/go/authorization"
	"github.com/opentdf/platform/protocol/go/entityresolution"
	"github.com/opentdf/platform/protocol/go/policy"
	attr "github.com/opentdf/platform/protocol/go/policy/attributes"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/sdk/sdkconnect"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/otel/trace/noop"
)

const otherHeld = "https://www.example.org/attr/foo/value/other-held"

type failingERS struct {
	sdkconnect.EntityResolutionServiceClient
}

func (failingERS) ResolveEntities(context.Context, *entityresolution.ResolveEntitiesRequest) (*entityresolution.ResolveEntitiesResponse, error) {
	return nil, errors.New("no answer")
}

// decisionLog asks about value1 for the user e1, whose entitlements query
// evaluates to, and returns what a log at INFO has.
func decisionLog(t *testing.T, query func(*rego.Rego), ers sdkconnect.EntityResolutionServiceClient) string {
	t.Helper()
	listAttributeResp = attr.ListAttributesResponse{}
	resolveEntitiesResp = entityresolution.ResolveEntitiesResponse{EntityRepresentations: []*entityresolution.EntityRepresentation{{OriginalId: "e1"}}}
	getAttributesByValueFqnsResponse = attr.GetAttributeValuesByFqnsResponse{FqnAttributeValues: map[string]*attr.GetAttributeValuesByFqnsResponse_AttributeAndValue{
		mockFqn1: {
			Attribute: &policy.Attribute{
				Name: mockAttrName, Namespace: &policy.Namespace{Name: mockNamespace},
				Rule:   policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF,
				Values: []*policy.Value{{Value: mockAttrValue1}},
			},
			Value: &policy.Value{Fqn: mockFqn1},
		},
	}}
	eval, err := rego.New(query).PrepareForEval(t.Context())
	require.NoError(t, err)

	buf := &bytes.Buffer{}
	base := slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelInfo, ReplaceAttr: audit.ReplaceAttrAuditLevel}))
	as := AuthorizationService{
		logger: &logger.Logger{Logger: base, Audit: audit.CreateAuditLogger(*base)},
		sdk:    &otdf.SDK{SubjectMapping: &mySubjectMappingClient{}, Attributes: &myAttributesClient{}, EntityResoution: ers},
		eval:   eval,
		Tracer: noop.NewTracerProvider().Tracer(""),
	}
	req := connect.NewRequest(&authorization.GetDecisionsRequest{DecisionRequests: []*authorization.DecisionRequest{{
		Actions: []*policy.Action{{}},
		EntityChains: []*authorization.EntityChain{{Id: "ec1", Entities: []*authorization.Entity{
			{Id: "e1", EntityType: &authorization.Entity_UserName{UserName: "bob.smith"}, Category: authorization.Entity_CATEGORY_SUBJECT},
		}}},
		ResourceAttributes: []*authorization.ResourceAttribute{{AttributeValueFqns: []string{mockFqn1}}},
	}}})
	_, _ = audit.ContextServerInterceptor(base)(func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		return as.GetDecisions(audit.ContextWithActorID(ctx, "asker"), req)
	})(t.Context(), req)
	return buf.String()
}

func TestAVersion1DecisionLineLeavesOutWhatThePersonHolds(t *testing.T) {
	for decision, tc := range map[string]struct{ held, result string }{
		"DECISION_PERMIT": {`"` + mockFqn1 + `", "` + otherHeld + `"`, "success"},
		"DECISION_DENY":   {`"` + otherHeld + `"`, "failure"},
	} {
		t.Run(decision, func(t *testing.T) {
			lines := decisionLog(t, rego.Query(`{"e1": [`+tc.held+`]}`), &myERSClient{})
			assert.NotContains(t, lines, otherHeld)
			var line struct {
				Audit map[string]any `json:"audit"`
			}
			audited := regexp.MustCompile(`(?m)^.*"level":"AUDIT".*$`).FindAllString(lines, -1)
			require.Len(t, audited, 1)
			require.NoError(t, json.Unmarshal([]byte(audited[0]), &line))
			event := line.Audit
			assert.Equal(t, map[string]any{
				"id":         "ec1",
				"attributes": []any{map[string]any{"entityId": "e1", "entityCategory": "CATEGORY_SUBJECT"}},
			}, event["actor"])
			assert.Equal(t, map[string]any{"entities": []any{map[string]any{"id": "e1", "decision": decision}}}, event["eventMetaData"])
			assert.Equal(t, map[string]any{"type": "read", "result": tc.result}, event["action"])
			object, ok := event["object"].(map[string]any)
			require.True(t, ok)
			assert.Equal(t, map[string]any{"assertions": nil, "permissions": nil, "attrs": []any{mockFqn1}}, object["attributes"])
		})
	}
}

// Entitlements that can't be used are reported without listing them.
func TestAVersion1ProblemLineLeavesOutWhatThePersonHolds(t *testing.T) {
	held := `{"e1": ["` + otherHeld + `"]}`
	for name, tc := range map[string]struct {
		query, says string
		ers         sdkconnect.EntityResolutionServiceClient
	}{
		"several results":   {`[` + held + `, ` + held + `][_]`, "multiple entitlement results", &myERSClient{}},
		"not a map":         {`["` + otherHeld + `"]`, "entitlements is not a map", &myERSClient{}},
		"entity missing":    {`{"e2": ["` + otherHeld + `"]}`, `"entity_index":0,"type":"<nil>"`, &myERSClient{}},
		"resolver has none": {held, "error calling ERS", failingERS{}},
	} {
		t.Run(name, func(t *testing.T) {
			lines := decisionLog(t, rego.Query(tc.query), tc.ers)
			assert.Contains(t, lines, tc.says)
			assert.NotContains(t, lines, otherHeld)
			assert.NotContains(t, lines, "bob.smith")
			for _, line := range strings.Split(lines, "\n") {
				if strings.Contains(line, tc.says) {
					assert.NotContains(t, line, `"e1"`, "the caller chose it")
				}
			}
		})
	}
	t.Run("no expressions", func(t *testing.T) {
		generated := ast.NewExpr(ast.BooleanTerm(true))
		generated.Generated = true
		lines := decisionLog(t, rego.ParsedQuery(ast.NewBody(generated)), &myERSClient{})
		assert.Contains(t, lines, `"level":"WARN","msg":"no entitlement expressions"}`)
	})
	t.Run("unknown value", func(t *testing.T) {
		buf := &bytes.Buffer{}
		as := &AuthorizationService{logger: &logger.Logger{Logger: slog.New(slog.NewJSONHandler(buf, nil))}}
		getComprehensiveHierarchy(map[string]*policy.Attribute{}, &attr.GetAttributeValuesByFqnsResponse{}, otherHeld, as, nil)
		assert.Contains(t, buf.String(), "no attribute definition found")
		assert.NotContains(t, buf.String(), otherHeld)
	})
}
