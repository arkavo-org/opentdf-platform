package readcount

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestAudience(t *testing.T) {
	for _, v := range []string{
		"https://arkavo.net/attr/official/value/x",
		"https://arkavo.net/attr/purchase/value/x",
		"https://arkavo.net/attr/creator/value/x",
		"https://patreon.arkavo.com/attr/campaign/value/1",
		"https://patreon.arkavo.com/attr/campaign-tier/value/1_gold",
		"HTTPS://arkavo.net/ATTR/official/value/X",
	} {
		assert.True(t, Audience(v), v)
	}
	for _, v := range []string{
		"",
		"https://arkavo.net/attr/official",
		"https://arkavo.net/attr/official/value/",
		"https://arkavo.net/attr/official/value/x/y",
		"https://arkavo.net/attr/officials/value/x",
		"https://arkavo.net/attr/content-category/value/none",
		"https://patreon.arkavo.com/attr/official/value/x",
		"https://patreon.arkavo.com/attr/arkavo-creator/value/publish",
		"https://example.com/?u=https://arkavo.net/attr/official/value/x",
	} {
		assert.False(t, Audience(v), v)
	}
}

func TestCategory(t *testing.T) {
	assert.True(t, Category("https://arkavo.net/attr/content-category/value/none"))
	assert.False(t, Category("https://arkavo.net/attr/content-category"))
	assert.False(t, Category("https://arkavo.net/attr/official/value/x"))
}

func TestCreatorIsTheSameWhateverTheOrder(t *testing.T) {
	official := "https://arkavo.net/attr/official/value/x"
	purchase := "https://arkavo.net/attr/purchase/value/x"
	campaign := "https://patreon.arkavo.com/attr/campaign/value/1"
	tier := "https://patreon.arkavo.com/attr/campaign-tier/value/1_gold"
	assert.Equal(t, official, Creator([]string{tier, campaign, purchase, official}))
	assert.Equal(t, campaign, Creator([]string{tier, campaign}))
	assert.Empty(t, Creator([]string{"https://arkavo.net/attr/content-category/value/none"}))
	assert.Empty(t, Creator(nil))
}

func TestAnOverLongValueIsNoAudience(t *testing.T) {
	const official = "https://arkavo.net/attr/official/value/"
	longest := official + strings.Repeat("x", maxValueLen-len(official))
	assert.True(t, Audience(longest))
	assert.False(t, Audience(longest+"x"))
	assert.Empty(t, Creator([]string{longest + "x"}))
	assert.False(t, Category("https://arkavo.net/attr/content-category/value/"+strings.Repeat("x", maxValueLen)))
}
