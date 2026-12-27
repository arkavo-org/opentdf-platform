package readcount

import "strings"

// The attribute definitions that say who may see a creator's content. No other
// attribute is creator content.
const (
	officialDefinition     = "https://arkavo.net/attr/official"
	purchaseDefinition     = "https://arkavo.net/attr/purchase"
	campaignDefinition     = "https://patreon.arkavo.com/attr/campaign"
	campaignTierDefinition = "https://patreon.arkavo.com/attr/campaign-tier"
)

// definitions is in the order Creator prefers them.
var definitions = []string{officialDefinition, purchaseDefinition, campaignDefinition, campaignTierDefinition}

// CreatorContent reports whether fqn is a value of an attribute that says who
// may see a creator's content.
func CreatorContent(fqn string) bool {
	return definitionOf(fqn) >= 0
}

// Creator is the one value of values that stands for the creator in a count,
// "" when none does.
func Creator(values []string) string {
	best, creator := len(definitions), ""
	for _, v := range values {
		if d := definitionOf(v); d >= 0 && d < best {
			best, creator = d, strings.ToLower(v)
		}
	}
	return creator
}

func definitionOf(fqn string) int {
	fqn = strings.ToLower(fqn)
	for i, d := range definitions {
		if v, ok := strings.CutPrefix(fqn, d+"/value/"); ok && v != "" && !strings.ContainsAny(v, "/?#") {
			return i
		}
	}
	return -1
}
