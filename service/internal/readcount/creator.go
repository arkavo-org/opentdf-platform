package readcount

import (
	"slices"
	"strings"
)

// The attribute definitions that say who may see a creator's content, in the
// order Creator prefers them. A definition missing here only means that its
// reads are logged one by one.
var audienceDefinitions = []string{
	"https://arkavo.net/attr/official",
	"https://arkavo.net/attr/purchase",
	"https://arkavo.net/attr/creator",
	"https://patreon.arkavo.com/attr/campaign",
	"https://patreon.arkavo.com/attr/campaign-tier",
}

// categoryDefinition says what a recording shows. A catalog's entries repeat
// their recording's values.
const categoryDefinition = "https://arkavo.net/attr/content-category"

// Audience reports whether fqn is a value of an attribute that says who may
// see a creator's content.
func Audience(fqn string) bool {
	return slices.Contains(audienceDefinitions, definitionOf(fqn))
}

// Category reports whether fqn is a content category.
func Category(fqn string) bool {
	return definitionOf(fqn) == categoryDefinition
}

// Creator is the one value of values that stands for the creator in a count,
// "" when none does.
func Creator(values []string) string {
	best, creator := len(audienceDefinitions), ""
	for _, v := range values {
		if d := slices.Index(audienceDefinitions, definitionOf(v)); d >= 0 && d < best {
			best, creator = d, strings.ToLower(v)
		}
	}
	return creator
}

// maxValueLen is the longest value FQN taken for an audience or a category. It
// bounds what one read can add to the counter.
const maxValueLen = 256

// definitionOf is the definition a value FQN belongs to, "" when fqn is not
// one or is longer than maxValueLen.
func definitionOf(fqn string) string {
	if len(fqn) > maxValueLen {
		return ""
	}
	definition, value, ok := strings.Cut(strings.ToLower(fqn), "/value/")
	if !ok || value == "" || strings.ContainsAny(value, "/?#") {
		return ""
	}
	return definition
}
