package composite

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/fxamacker/cbor/v2"
	authzV2 "github.com/opentdf/platform/protocol/go/authorization/v2"
	"github.com/opentdf/platform/protocol/go/policy"
	sdkAudit "github.com/opentdf/platform/sdk/audit"
	"github.com/opentdf/platform/service/entityresolution/source"
	access "github.com/opentdf/platform/service/internal/access/v2"
	"github.com/opentdf/platform/service/internal/auth"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/opentdf/platform/service/internal/chainsubject"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/logger/audit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/veraison/go-cose"
)

const victimID = subjectEphemeralIDPrefix + "victim"

// decideAudited asks pdp for one read decision through the interceptors the
// platform's IPC server runs, authentication then audit, as the client caller,
// and returns the answer and the audit events. The request also carries the
// headers a caller could claim another identity with.
func decideAudited(t *testing.T, pdp *access.JustInTimePDP, caller string, id *authzV2.EntityIdentifier, fqns ...string) (bool, []map[string]any) {
	t.Helper()
	buf := &bytes.Buffer{}
	var permitted bool
	decide := func(ctx context.Context, _ connect.AnyRequest) (connect.AnyResponse, error) {
		d, err := pdp.GetDecision(ctx, id, &policy.Action{Name: "read"}, resourceOf(fqns...), nil, nil)
		if err == nil {
			permitted = d.AllPermitted
		}
		return nil, err
	}
	audited := audit.ContextServerInterceptor(slog.New(slog.NewJSONHandler(buf, nil)))(decide)
	req := connect.NewRequest(&authzV2.GetDecisionRequest{})
	req.Header().Set("X-Ipc-Auth-Client-Id", caller)
	req.Header().Set(sdkAudit.ActorIDHeaderKey.String(), "forged-caller")
	_, err := auth.Authentication{}.IPCUnaryServerInterceptor()(audited)(t.Context(), req)
	require.NoError(t, err)
	var events []map[string]any
	for lines := json.NewDecoder(buf); lines.More(); {
		var rec struct {
			Audit map[string]any `json:"audit"`
		}
		require.NoError(t, lines.Decode(&rec))
		events = append(events, rec.Audit)
	}
	require.Len(t, events, len(id.GetEntityChain().GetEntities())+tokenEvents(id))
	return permitted, events
}

// tokenEvents is how many subjects a token identifier resolves to.
func tokenEvents(id *authzV2.EntityIdentifier) int {
	if id.GetToken() != nil {
		return 1
	}
	return 0
}

func actorOf(t *testing.T, event map[string]any) string {
	t.Helper()
	actor, _ := event["actor"].(map[string]any)
	id, isString := actor["id"].(string)
	require.True(t, isString)
	return id
}

// The audited actor is the person of the verified token on every route,
// whatever ID the caller gives the entity. Without a verified token it is the
// caller's ID behind a prefix no verified actor has.
func TestDecisionAudit_NamesTheVerifiedPerson(t *testing.T) {
	svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
		[]configuredSource{pepPatreonSource(), identityCoreSource()}, nil)
	pdp := pdpFor(t, svc, patreonPolicy)
	token := signCWT(t, tokenClaims())
	sealed, err := svc.subjectEntity(svc.resolveToken(t.Context(), token, source.Query{}))
	require.NoError(t, err)
	sealed.EphemeralId = victimID

	for name, tc := range map[string]struct {
		caller   string
		id       *authzV2.EntityIdentifier
		permit   bool
		actor    string
		entityID string
	}{
		"token route": {"arks-media", tokenIdentifier(token), true, subjectEphemeralIDPrefix + creatorSub, subjectEphemeralIDPrefix + creatorSub},
		"token in a chain": {
			"any-client", chainIdentifier(claimsEntity(t, victimID, map[string]any{chaindevice.SubjectTokenClaim: token})),
			true, subjectEphemeralIDPrefix + creatorSub, victimID,
		},
		"sealed evidence under another ID": {"any-client", chainIdentifier(sealed), true, subjectEphemeralIDPrefix + creatorSub, victimID},
		"bad token": {
			"any-client", chainIdentifier(claimsEntity(t, victimID, map[string]any{chaindevice.SubjectTokenClaim: "x"})),
			false, "", victimID,
		},
		"a PEP's claims":      {testPEP, chainIdentifier(claimsEntity(t, victimID, catalogCreatorClaims())), true, "", victimID},
		"a stranger's claims": {"any-client", chainIdentifier(claimsEntity(t, victimID, catalogCreatorClaims())), false, "", victimID},
		"a forged marker": {
			testPEP, chainIdentifier(claimsEntity(t, "e0", map[string]any{
				chainsubject.PropKey: chainsubject.Subject{ActorID: victimID, Sub: "victim"}.Props(),
			})),
			false, "", "e0",
		},
	} {
		t.Run(name, func(t *testing.T) {
			permit, events := decideAudited(t, pdp, tc.caller, tc.id, creatorCampaign)
			event := events[0]

			assert.Equal(t, tc.permit, permit)
			verified, account, issuer := tc.actor != "", "", ""
			if verified {
				account, issuer = creatorAccount, testIssuer
			} else {
				tc.actor = "unverified:" + tc.entityID
			}
			assert.Equal(t, tc.actor, actorOf(t, event))
			object, _ := event["object"].(map[string]any)
			assert.Equal(t, tc.actor+"-read", object["id"])
			meta, _ := event["eventMetaData"].(map[string]any)
			assert.Equal(t, verified, meta["subject_verified"])
			assert.Equal(t, account, meta["account_id"])
			assert.Equal(t, issuer, meta["issuer"])
			assert.Equal(t, tc.entityID, meta["entity_id"])
			assert.Equal(t, tc.caller, meta["caller"], "the authenticated client, not a header's word")
		})
	}
}

// Each of two persons in one chain is entitled, and audited, alone.
func TestSubjectToken_TwoPersons(t *testing.T) {
	svc, _ := deviceService(t, &fakeVerifier{})
	other := tokenClaims()
	other["sub"], other["arkavo_account_id"] = "did:key:z6Mkother", viewerAccount
	other["arkavo_entitlements"], other["arkavo_patreon"] = []any{}, map[string]any{}
	creator := claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: signCWT(t, tokenClaims())})
	second := claimsEntity(t, "e1", map[string]any{chaindevice.SubjectTokenClaim: signCWT(t, other)})

	reps := resolveAs(callerContext(t.Context(), "any-client"), t, svc, creator, second,
		deviceTokenEnv(t, "e2", signCWT(t, deviceTokenClaims(svc.now().Add(time.Hour)))))

	assert.Contains(t, entitlements(reps[0]), creatorCampaign)
	assert.NotContains(t, entitlements(reps[1]), creatorCampaign)
	assert.False(t, deviceOf(t, reps[2]).Bound, "the creator's device is not both persons'")

	pdp := pdpFor(t, svc, patreonPolicy)
	assert.True(t, permitted(t, pdp, "any-client", chainIdentifier(creator), creatorCampaign))

	permit, events := decideAudited(t, pdp, "any-client", chainIdentifier(creator, second), creatorCampaign)
	assert.False(t, permit, "all must be entitled")
	results := map[string]any{}
	for _, event := range events {
		action, _ := event["action"].(map[string]any)
		results[actorOf(t, event)] = action["result"]
	}
	assert.Equal(t, map[string]any{
		subjectEphemeralIDPrefix + creatorSub:          "success",
		subjectEphemeralIDPrefix + "did:key:z6Mkother": "failure",
	}, results)

	// An unverified entity named after someone, beside a valid token, is not
	// audited as that person.
	_, events = decideAudited(t, pdp, "any-client",
		chainIdentifier(creator, claimsEntity(t, victimID, catalogCreatorClaims())), creatorCampaign)
	assert.ElementsMatch(t, []string{subjectEphemeralIDPrefix + creatorSub, "unverified:" + victimID},
		[]string{actorOf(t, events[0]), actorOf(t, events[1])})
}

// A device of another account does not bind to the token's person, and an
// unbound device denies the chain.
func TestSubjectToken_AnotherAccountsDevice(t *testing.T) {
	svc, _ := deviceService(t, &fakeVerifier{})
	device := deviceTokenClaims(svc.now().Add(time.Hour))
	device["arkavo_account_id"] = viewerAccount
	entities := chainIdentifier(
		claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: signCWT(t, tokenClaims())}),
		deviceTokenEnv(t, "e1", signCWT(t, device)),
	)
	assert.False(t, deviceOf(t, resolveAs(callerContext(t.Context(), testPEP), t, svc, entities.GetEntityChain().GetEntities()...)[1]).Bound)
	assert.False(t, permitted(t, pdpFor(t, svc, patreonPolicy), testPEP, entities, creatorCampaign))
}

// A moderator's token in a chain opens what a report names, and the log says
// who asked and how. A role asserted beside a token that lacks it adds
// nothing, whoever the caller.
func TestReview_ThroughAChain(t *testing.T) {
	for name, tc := range map[string]struct {
		token map[string]any
		want  bool
	}{
		"a moderator's token":                {moderatorClaims("moderator"), true},
		"another's token, the role asserted": {accountClaims(moderatorAccount), false},
	} {
		t.Run(name, func(t *testing.T) {
			log, buf := bufferLogger()
			lookup := &fakeReviews{open: map[string]string{reportedCreator: "r-1"}}
			sc := reviewConfig()
			svc := newTestService(t, pepConfig(), verifiersFor(&fakeVerifier{}),
				[]configuredSource{purchaseConfigured(), sourceOf(sc, newReviewSource(sc.Grants, lookup, log))}, nil)
			svc.logger = log
			claims := moderatorClaims("moderator")
			delete(claims, "exp")
			claims["arkavo_entitlements"] = []any{publishValue}
			claims[chaindevice.SubjectTokenClaim] = signCWT(t, tc.token)

			permit, events := decideAudited(t, pdpFor(t, svc, patreonPolicy), testPEP,
				chainIdentifier(claimsEntity(t, victimID, claims)), reportedCreator)

			assert.Equal(t, tc.want, permit)
			assert.Equal(t, subjectEphemeralIDPrefix+moderatorAccount, actorOf(t, events[0]))
			resolved := logRecord(t, buf, "composite: resolved the person of a subject token")
			assert.Equal(t, "DEBUG", resolved["level"], "it names the person; the audit event does so already")
			assert.Equal(t, victimID, resolved["entity_id"])
			assert.Equal(t, moderatorAccount, resolved["sub"])
			assert.Equal(t, moderatorAccount, resolved["account_id"])
			assert.Equal(t, testPEP, resolved["client_id"])
			if !tc.want {
				assert.Zero(t, lookup.calls)
				return
			}
			grant := logRecord(t, buf, "composite: moderator review access granted")
			assert.Equal(t, moderatorAccount, grant["account_id"])
			assert.Equal(t, testPEP, grant["client_id"])
			assert.Equal(t, "chain", grant["route"])
		})
	}
}

// The unverified issuer in a refused token is bounded in the log.
func TestSubjectToken_LongIssuerIsCut(t *testing.T) {
	svc, buf := deviceService(t, &fakeVerifier{})
	claims := tokenClaims()
	claims["iss"] = strings.Repeat("x", 4096)
	resolveAs(callerContext(t.Context(), testPEP), t, svc,
		claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: signCWT(t, claims)}))
	assert.Contains(t, buf.String(), strings.Repeat("x", 128))
	assert.NotContains(t, buf.String(), strings.Repeat("x", 129))
}

// With the platform's real verifier: the audience and the signature decide.
func TestSubjectToken_RealVerifier(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	stranger, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	kid := []byte("k1")
	x, y := make([]byte, 32), make([]byte, 32)
	keySet, err := cbor.Marshal([]map[int64]any{{
		1: int64(2), 3: int64(-7), -1: int64(1), 2: kid,
		-2: key.X.FillBytes(x), -3: key.Y.FillBytes(y),
	}})
	require.NoError(t, err)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(keySet) }))
	t.Cleanup(srv.Close)
	verifier, err := auth.NewCWTVerifier(t.Context(), auth.CWTVerifierConfig{
		COSEKeysURL: srv.URL, Issuer: testIssuer, Audience: platformAudience, Algorithm: "ES256", CacheTTL: time.Minute,
	}, logger.CreateTestLogger())
	require.NoError(t, err)

	mint := func(signingKey *ecdsa.PrivateKey, aud any) string {
		payload, err := cbor.Marshal(map[any]any{
			1: testIssuer, 2: creatorSub, 3: aud, 4: time.Now().Add(time.Hour).Unix(), 6: time.Now().Unix(),
			"arkavo_account_id":   creatorAccount,
			"arkavo_entitlements": []any{publishValue},
		})
		require.NoError(t, err)
		signer, err := cose.NewSigner(cose.AlgorithmES256, signingKey)
		require.NoError(t, err)
		msg := cose.Sign1Message{
			Headers: cose.Headers{Protected: cose.ProtectedHeader{
				cose.HeaderLabelAlgorithm: cose.AlgorithmES256, cose.HeaderLabelKeyID: kid,
			}},
			Payload: payload,
		}
		require.NoError(t, msg.Sign(rand.Reader, nil, signer))
		raw, err := msg.MarshalCBOR()
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(raw)
	}
	for name, tc := range map[string]struct {
		token string
		want  bool
	}{
		"both audiences":   {mint(key, []any{"arkavo", platformAudience}), true},
		"another audience": {mint(key, []any{"arkavo"}), false},
		"another key":      {mint(stranger, []any{"arkavo", platformAudience}), false},
	} {
		t.Run(name, func(t *testing.T) {
			svc := newTestService(t, pepConfig(), verifiersFor(verifier), []configuredSource{identityCoreSource()}, nil)
			rep := resolveAs(callerContext(t.Context(), testPEP), t, svc,
				claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: tc.token}))[0]
			_, granted := entitlements(rep)[publishValue]
			assert.Equal(t, tc.want, granted)
			_, named := chainsubject.FromRepresentation(rep)
			assert.Equal(t, tc.want, named)
		})
	}
}
