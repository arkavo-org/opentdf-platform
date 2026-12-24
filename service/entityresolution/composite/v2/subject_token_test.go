package composite

import (
	"errors"
	"testing"
	"time"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/protocol/go/entity"
	entityresolutionV2 "github.com/opentdf/platform/protocol/go/entityresolution/v2"
	"github.com/opentdf/platform/service/internal/chaindevice"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// tokenClaims are the creator's claims in a session token that lasts an hour.
func tokenClaims() map[string]any {
	claims := catalogCreatorClaims()
	claims["exp"] = time.Now().Add(time.Hour)
	return claims
}

// A person's token in a chain is verified and grants what the person holds,
// whoever the caller is, and a device of the same account binds to it.
func TestSubjectToken_VerifiedForAnyCaller(t *testing.T) {
	for _, caller := range []string{testPEP, "not-a-pep"} {
		t.Run(caller, func(t *testing.T) {
			verifier := &fakeVerifier{}
			svc, buf := deviceService(t, verifier)
			token := signCWT(t, tokenClaims())
			device := signCWT(t, deviceTokenClaims(svc.now().Add(time.Hour)))

			reps := resolveAs(callerContext(t.Context(), caller), t, svc,
				claimsEntity(t, "e0", map[string]any{chaindevice.SubjectTokenClaim: token}),
				deviceTokenEnv(t, "e1", device))

			assert.Equal(t, map[string][]string{creatorCampaign: {"read"}, creatorSupporter: {"read"}, publishValue: {"publish"}}, entitlements(reps[0]),
				"a verified token also reaches the sources a PEP's claims do not")
			assert.True(t, deviceOf(t, reps[1]).Bound, "the device binds to the token's account")
			assert.EqualValues(t, 2, verifier.calls.Load())
			assert.NotContains(t, buf.String(), token, "the raw token is never logged")
		})
	}
}

// Anything but a verified person's token grants nothing. The claims beside it
// are never read, though the caller is a PEP whose claims count, and no
// device binds to it.
func TestSubjectToken_InvalidGrantsNothing(t *testing.T) {
	expired := tokenClaims()
	expired["exp"] = time.Now().Add(-time.Minute)
	otherIssuer := tokenClaims()
	otherIssuer["iss"] = "https://identity.example"
	agent := tokenClaims()
	agent["arkavo_swarm"] = map[string]any{"swarm_id": "s"}

	for name, tc := range map[string]struct {
		verifier *fakeVerifier
		token    any
	}{
		"does not verify":       {&fakeVerifier{err: errors.New("bad signature")}, signCWT(t, tokenClaims())},
		"expired":               {&fakeVerifier{}, signCWT(t, expired)},
		"issuer not configured": {&fakeVerifier{}, signCWT(t, otherIssuer)},
		"an agent's":            {&fakeVerifier{}, signCWT(t, agent)},
		"a device's":            {&fakeVerifier{}, signCWT(t, deviceTokenClaims(time.Now().Add(time.Hour)))},
		"not a CWT":             {&fakeVerifier{}, "not-a-token"},
		"empty":                 {&fakeVerifier{}, ""},
		"not a string":          {&fakeVerifier{}, 42.0},
	} {
		t.Run(name, func(t *testing.T) {
			svc, buf := deviceService(t, tc.verifier)
			claims := catalogCreatorClaims()
			claims[chaindevice.SubjectTokenClaim] = tc.token

			reps := resolveAs(callerContext(t.Context(), testPEP), t, svc,
				claimsEntity(t, "e0", claims),
				deviceTokenEnv(t, "e1", signCWT(t, deviceTokenClaims(svc.now().Add(time.Hour)))))

			assert.Empty(t, reps[0].GetDirectEntitlements())
			assert.False(t, deviceOf(t, reps[1]).Bound)
			rec := logRecord(t, buf, "composite: subject token is not a verified person's token; it gets no grants")
			assert.Equal(t, "WARN", rec["level"])
			assert.Equal(t, "e0", rec["entity_id"])
			if token, isString := tc.token.(string); isString && token != "" {
				assert.NotContains(t, buf.String(), token, "the raw token is never logged")
			}
		})
	}
}

// The PDP does not decide an environment entity, so a person's token in one
// would be ignored. The request is refused before anything is resolved.
func TestSubjectToken_InEnvironmentIsRefused(t *testing.T) {
	verifier := &fakeVerifier{}
	svc, buf := deviceService(t, verifier)
	token := signCWT(t, tokenClaims())

	_, err := svc.ResolveEntities(callerContext(t.Context(), testPEP), connect.NewRequest(&entityresolutionV2.ResolveEntitiesRequest{
		Entities: []*entity.Entity{
			claimsEntity(t, "e0", catalogCreatorClaims()),
			environmentEntity(t, "e1", map[string]any{chaindevice.SubjectTokenClaim: token}),
		},
	}))

	require.Error(t, err)
	assert.Equal(t, connect.CodeInvalidArgument, connect.CodeOf(err))
	assert.Contains(t, err.Error(), `"e1"`)
	assert.Zero(t, verifier.calls.Load())
	assert.NotContains(t, buf.String(), token, "the raw token is never logged")
}
