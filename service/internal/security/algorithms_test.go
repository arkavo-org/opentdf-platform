package security

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestStandardCrypto_Algorithms(t *testing.T) {
	c := StandardCrypto{keysByAlg: map[string]keylist{
		AlgorithmRSA2048:   {"r1": nil, "r2": nil},
		AlgorithmMLKEM1024: {"m1": nil},
		AlgorithmECP256R1:  {},
	}}
	assert.Equal(t, []string{AlgorithmMLKEM1024, AlgorithmRSA2048}, c.Algorithms())
	assert.Empty(t, StandardCrypto{}.Algorithms())
}
