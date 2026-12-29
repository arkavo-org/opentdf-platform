package kas

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/opentdf/platform/lib/ocrypto"
	"github.com/opentdf/platform/service/internal/security"
	"github.com/opentdf/platform/service/internal/server"
	"github.com/opentdf/platform/service/kas/access"
	"github.com/opentdf/platform/service/logger"
	"github.com/opentdf/platform/service/pkg/config"
	"github.com/opentdf/platform/service/pkg/serviceregistry"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ecOnlyCrypto holds one ec:secp256r1 key, e1.
func ecOnlyCrypto(t *testing.T) *security.StandardCrypto {
	t.Helper()
	pair, err := ocrypto.NewECKeyPair(ocrypto.ECCModeSecp256r1)
	require.NoError(t, err)
	private, err := pair.PrivateKeyInPemFormat()
	require.NoError(t, err)
	public, err := pair.PublicKeyInPemFormat()
	require.NoError(t, err)
	dir := t.TempDir()
	privatePath, publicPath := filepath.Join(dir, "private.pem"), filepath.Join(dir, "public.pem")
	require.NoError(t, os.WriteFile(privatePath, []byte(private), 0o600))
	require.NoError(t, os.WriteFile(publicPath, []byte(public), 0o600))
	sc, err := security.NewStandardCrypto(security.StandardConfig{Keys: []security.KeyPairInfo{
		{Algorithm: security.AlgorithmECP256R1, KID: "e1", Private: privatePath, Certificate: publicPath},
	}})
	require.NoError(t, err)
	return sc
}

// A configuration change that leaves out the algorithm of a loaded key is
// refused, and the configuration in use stays.
func TestOnConfigUpdate_AllowedAlgorithms(t *testing.T) {
	sc := ecOnlyCrypto(t)
	p := &access.Provider{Logger: logger.CreateTestLogger(), CryptoProvider: sc} //nolint:staticcheck // Legacy field retained during migration.
	update := OnConfigUpdate(p)

	require.NoError(t, update(t.Context(), config.ServiceConfig{"allowed_algorithms": []any{security.AlgorithmECP256R1}}))
	assert.Equal(t, []string{security.AlgorithmECP256R1}, p.AllowedAlgorithms)

	err := update(t.Context(), config.ServiceConfig{"allowed_algorithms": []any{security.AlgorithmMLKEM1024}})
	require.ErrorIs(t, err, access.ErrConfig)
	assert.Equal(t, []string{security.AlgorithmECP256R1}, p.AllowedAlgorithms)

	require.NoError(t, update(t.Context(), config.ServiceConfig{}))
	assert.Nil(t, p.AllowedAlgorithms)
}

// Without a crypto provider, as with key management on at startup, the loaded
// keys can't be checked, so a change that sets a list is refused.
func TestOnConfigUpdate_AllowedAlgorithmsUnchecked(t *testing.T) {
	p := &access.Provider{Logger: logger.CreateTestLogger()}
	update := OnConfigUpdate(p)
	require.NoError(t, update(t.Context(), config.ServiceConfig{"root_key": "x"}))
	err := update(t.Context(), config.ServiceConfig{"allowed_algorithms": []any{security.AlgorithmECP256R1}})
	require.ErrorIs(t, err, access.ErrConfig)
	assert.Equal(t, "x", p.RootKey)
	assert.Nil(t, p.AllowedAlgorithms)
}

// The server doesn't start with a loaded key the list leaves out.
func TestRegistration_AllowedAlgorithms(t *testing.T) {
	start := func(allowed ...any) (err error) {
		defer func() {
			if r := recover(); r != nil {
				var ok bool
				if err, ok = r.(error); !ok {
					panic(r)
				}
			}
		}()
		srp := serviceregistry.RegistrationParams{
			Config:                 config.ServiceConfig{"allowed_algorithms": allowed, "registered_kas_uri": "https://kas.example.com"},
			Security:               &config.SecurityConfig{},
			Logger:                 logger.CreateTestLogger(),
			OTDF:                   &server.OpenTDFServer{CryptoProvider: ecOnlyCrypto(t)},
			RegisterReadinessCheck: func(string, func(context.Context) error) error { return nil },
		}
		_, _ = NewRegistration().RegisterFunc(srp)
		return nil
	}
	require.NoError(t, start(security.AlgorithmECP256R1))
	err := start(security.AlgorithmMLKEM1024)
	require.ErrorIs(t, err, access.ErrConfig)
	assert.ErrorContains(t, err, "ec:secp256r1")
}
