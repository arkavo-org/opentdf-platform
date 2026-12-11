package denyreason

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/types/known/structpb"
)

const (
	other    = "00000000-0000-4000-8000-0000000000bb"
	purchase = purchaseDefinition + "/value/" + other
	creator  = creatorDefinition + "/value/" + other
	campaign = campaignDefinition + "/value/13167240"
	tier     = campaignTierDefinition + "/value/13167240_supporter"
	classif  = "https://patreon.arkavo.com/attr/classification/value/paid"
)

func held(fqns ...string) func(string) bool {
	return func(v string) bool {
		for _, f := range fqns {
			if f == v {
				return true
			}
		}
		return false
	}
}

func TestReason(t *testing.T) {
	person := Notes{Person: true}
	refused := Notes{Person: true, Refused: []string{purchase}}
	for name, tc := range map[string]struct {
		in   Input
		want string
	}{
		"not a person":                {Input{Notes: Notes{Refused: []string{purchase}}, Values: []string{purchase}}, ""},
		"all held, still denied":      {Input{Notes: person, Values: []string{purchase}, Entitled: held(purchase)}, Denied},
		"lookup failed":               {Input{Notes: Notes{Person: true, Unanswered: []string{purchase}}, Values: []string{purchase}}, Unavailable},
		"unavailable beats axes":      {Input{Notes: Notes{Person: true, Unanswered: []string{purchase}}, Values: []string{purchase, creator}}, Unavailable},
		"other value unanswered":      {Input{Notes: Notes{Person: true, Unanswered: []string{creator}, Refused: []string{purchase}}, Values: []string{purchase}}, SubscriptionAvailable},
		"two axes":                    {Input{Notes: refused, Values: []string{purchase, creator}}, Denied},
		"device beats subscription":   {Input{Notes: refused, Values: []string{purchase}, DeviceDropped: map[string]string{purchase: "cap"}}, Device},
		"device on creator":           {Input{Notes: person, Values: []string{creator}, DeviceDropped: map[string]string{creator: "requirement"}}, Device},
		"owner only":                  {Input{Notes: person, Values: []string{creator}}, OwnerOnly},
		"campaign":                    {Input{Notes: person, Values: []string{campaign}}, PatreonMembership},
		"campaign and tier, one axis": {Input{Notes: person, Values: []string{campaign, tier}, Entitled: held(campaign)}, PatreonMembership},
		"tier alone":                  {Input{Notes: person, Values: []string{campaign, tier}}, PatreonMembership},
		"subscription":                {Input{Notes: refused, Values: []string{purchase}}, SubscriptionAvailable},
		"case folded":                 {Input{Notes: refused, Values: []string{"HTTPS://ARKAVO.NET/attr/purchase/value/" + other}}, SubscriptionAvailable},
		"purchase not looked up":      {Input{Notes: person, Values: []string{purchase}}, Denied},
		"other axis":                  {Input{Notes: person, Values: []string{classif}}, Denied},
		"not a value fqn":             {Input{Notes: person, Values: []string{"garbage"}}, Denied},
	} {
		t.Run(name, func(t *testing.T) { assert.Equal(t, tc.want, Reason(tc.in)) })
	}
}

func TestNotes_RoundTrip(t *testing.T) {
	n := Notes{Person: true, Refused: []string{purchase}, Unanswered: []string{creator}}
	st, err := structpb.NewStruct(map[string]any{PropKey: n.Props(), "other": "x"})
	require.NoError(t, err)
	assert.Equal(t, n, FromProps([]*structpb.Struct{st}))
	assert.Equal(t, Notes{}, FromProps(nil))
}

// Notes are sealed into ERS evidence as JSON, so their member names are wire
// format: evidence sealed before the tags were added must still open.
func TestNotesJSONNames(t *testing.T) {
	n := Notes{Person: true, Refused: []string{purchase}, Unanswered: []string{creator}}
	got, err := json.Marshal(n)
	require.NoError(t, err)
	assert.JSONEq(t, `{"Person":true,"Refused":["`+purchase+`"],"Unanswered":["`+creator+`"]}`, string(got))

	var back Notes
	require.NoError(t, json.Unmarshal(got, &back))
	assert.Equal(t, n, back)
}
