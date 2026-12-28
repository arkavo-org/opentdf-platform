package access

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"connectrpc.com/connect"
	"github.com/opentdf/platform/service/internal/security"
)

// servedAlgorithms are the names allowed_algorithms may hold: the algorithms
// a public key request can ask for.
var servedAlgorithms = []string{security.AlgorithmRSA2048, security.AlgorithmECP256R1, security.AlgorithmMLKEM1024}

// validateAlgorithms checks allowed_algorithms and that the keyring, or the
// older eccertid and rsacertid, keep to it.
func (kasCfg *KASConfig) validateAlgorithms() error {
	if kasCfg.AllowedAlgorithms == nil {
		return nil
	}
	if len(kasCfg.AllowedAlgorithms) == 0 {
		return fmt.Errorf("%w: allowed_algorithms is an empty list; leave it out to set no limit", ErrConfig)
	}
	for i, alg := range kasCfg.AllowedAlgorithms {
		if !slices.Contains(servedAlgorithms, alg) {
			return fmt.Errorf("%w: allowed_algorithms: %q is not one of %s", ErrConfig, alg, strings.Join(servedAlgorithms, ", "))
		}
		if slices.Contains(kasCfg.AllowedAlgorithms[:i], alg) {
			return fmt.Errorf("%w: allowed_algorithms names %q twice", ErrConfig, alg)
		}
	}
	if kasCfg.Preview.KeyManagement {
		return fmt.Errorf("%w: allowed_algorithms can't be used with preview.key_management, whose registry keys it doesn't check", ErrConfig)
	}
	for _, key := range kasCfg.Keyring {
		if key.Algorithm == "" {
			return fmt.Errorf("%w: keyring key %q has no alg, which allowed_algorithms needs", ErrConfig, key.KID)
		}
		if !kasCfg.allowsAlgorithm(key.Algorithm) {
			return fmt.Errorf("%w: keyring key %q is %s, which allowed_algorithms leaves out", ErrConfig, key.KID, key.Algorithm)
		}
	}
	if kasCfg.ECCertID != "" && !kasCfg.allowsAlgorithm(security.AlgorithmECP256R1) {
		return fmt.Errorf("%w: eccertid names a key for %s, which allowed_algorithms leaves out", ErrConfig, security.AlgorithmECP256R1)
	}
	if kasCfg.RSACertID != "" && !kasCfg.allowsAlgorithm(security.AlgorithmRSA2048) {
		return fmt.Errorf("%w: rsacertid names a key for %s, which allowed_algorithms leaves out", ErrConfig, security.AlgorithmRSA2048)
	}
	return nil
}

// CheckLoadedKeys reports the algorithms of loaded keys that
// allowed_algorithms leaves out. A loaded key can unwrap by its kid even when
// no keyring names it. Without a crypto provider the keys can't be checked, and
// a list is refused.
func (kasCfg *KASConfig) CheckLoadedKeys(c *security.StandardCrypto) error {
	if kasCfg.AllowedAlgorithms == nil {
		return nil
	}
	if c == nil {
		return fmt.Errorf("%w: allowed_algorithms can't be used here: the server started without server.cryptoProvider keys to check, or with preview.key_management", ErrConfig)
	}
	var errs []error
	for _, alg := range c.Algorithms() {
		if !kasCfg.allowsAlgorithm(alg) {
			errs = append(errs, fmt.Errorf("%w: server.cryptoProvider holds a key for %s, which allowed_algorithms leaves out", ErrConfig, alg))
		}
	}
	return errors.Join(errs...)
}

func (kasCfg *KASConfig) allowsAlgorithm(alg string) bool {
	return kasCfg.AllowedAlgorithms == nil || slices.Contains(kasCfg.AllowedAlgorithms, alg)
}

// publicKeyAlgorithm is the algorithm a public key request asks for: the one
// it names, or else the first allowed one (rsa:2048 when there is no limit).
func (p *Provider) publicKeyAlgorithm(ctx context.Context, requested string) (string, error) {
	switch {
	case requested == "" && len(p.AllowedAlgorithms) > 0:
		return p.AllowedAlgorithms[0], nil
	case requested == "":
		return security.AlgorithmRSA2048, nil
	case !p.allowsAlgorithm(requested):
		p.Logger.WarnContext(ctx, "public key algorithm not in allowed_algorithms", slog.String("algorithm", requested))
		return "", connect.NewError(connect.CodeNotFound, errors.Join(ErrConfig, errors.New(errWordAlgorithmNotAllowed)))
	default:
		return requested, nil
	}
}

// checkClientKeyAlgorithm refuses a client session key of an algorithm
// allowed_algorithms leaves out. alg stands for its family: a session key may
// be an RSA key of another size, or an EC key on another curve.
func (p *Provider) checkClientKeyAlgorithm(ctx context.Context, alg string) error {
	if p.allowsAlgorithm(alg) {
		return nil
	}
	p.Logger.WarnContext(ctx, "clientPublicKey algorithm not in allowed_algorithms", slog.String("algorithm", alg))
	return err400(errWordAlgorithmNotAllowed)
}

// allowsKeyType is allowsAlgorithm for a key access object's type. A type the
// KAS doesn't know is left to the caller.
func (kasCfg *KASConfig) allowsKeyType(keyType string) bool {
	switch keyType {
	case "wrapped":
		return kasCfg.allowsAlgorithm(security.AlgorithmRSA2048)
	case "ec-wrapped":
		return kasCfg.allowsAlgorithm(security.AlgorithmECP256R1)
	case keyTypeMLKEM:
		return kasCfg.allowsAlgorithm(security.AlgorithmMLKEM1024)
	default:
		return true
	}
}
