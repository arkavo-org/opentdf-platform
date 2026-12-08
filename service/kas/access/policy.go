package access

import (
	"github.com/google/uuid"
	"github.com/opentdf/platform/service/logger/audit"
)

type Policy struct {
	UUID uuid.UUID  `json:"uuid"`
	Body PolicyBody `json:"body"`

	// reservedForLicensedKeyServer is set by decodePolicy when the policy
	// has a top-level member named reservedPolicyMember (any value).
	reservedForLicensedKeyServer bool
}

type PolicyBody struct {
	DataAttributes []Attribute `json:"dataAttributes"`
	Dissem         []string    `json:"dissem"`
}

// Audit helper methods
func ConvertToAuditKasPolicy(policy Policy) audit.KasPolicy {
	return audit.KasPolicy{
		UUID: policy.UUID,
		Body: audit.KasPolicyBody{
			DataAttributes: convertToAuditKasBodyDataAttributes(policy.Body.DataAttributes),
			Dissem:         policy.Body.Dissem,
		},
	}
}

func convertToAuditKasBodyDataAttributes(dataAttributes []Attribute) []audit.KasAttribute {
	var kasAttributes []audit.KasAttribute
	for _, attribute := range dataAttributes {
		kasAttributes = append(kasAttributes, audit.KasAttribute{
			URI: attribute.URI,
		})
	}
	return kasAttributes
}
