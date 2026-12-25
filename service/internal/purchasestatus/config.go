// Package purchasestatus asks identity whether a buyer holds unexpired access
// to a creator's sold content (opentdf-platform#78). The composite entity
// resolver's purchase source consults it and grants a buyer read on
// https://arkavo.net/attr/purchase/value/<creator> only on a clear yes.
// Contract: identity GET /accounts/{buyer}/purchases/{creator}, the service
// CWT in X-Auth-Token and both ids bare UUIDs, 200 {"expires_at": <unix
// seconds>} or 404.
package purchasestatus

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/url"
	"time"

	"github.com/opentdf/platform/service/internal/servicetoken"
)

// maxDuration caps timeout and cache_ttl, so a refund or expiry takes effect
// within about 5 s.
const maxDuration = 5 * time.Second

// Config is services.entityresolution.purchase_lookup (the composite
// resolver). Leaving every field unset turns buyer lookups off; the purchase
// source then grants only a creator's own value.
type Config struct {
	// URL is the identity (authnz-rs) base URL, e.g. https://identity.arkavo.net.
	// It serves both the lookup and the service CWT.
	URL string `mapstructure:"url" json:"url"`
	// ClientID and ClientSecret mint the service CWT (client_credentials).
	// Identity admits clients on its ENTITY_CLIENT_IDS or ADMIN_CLIENT_IDS.
	ClientID     string              `mapstructure:"client_id" json:"client_id"`
	ClientSecret servicetoken.Secret `mapstructure:"client_secret" json:"client_secret"`
	// Timeout bounds each call; zero means 3 s. At most 5 s. The resolver's
	// source deadline usually bounds it first.
	Timeout time.Duration `mapstructure:"timeout" json:"timeout"`
	// CacheTTL is how long an answer is reused: a yes never past its
	// expires_at, and a no, so a new purchase applies within it; zero
	// means 5 s. At most 5 s.
	CacheTTL time.Duration `mapstructure:"cache_ttl" json:"cache_ttl"`
}

// Enabled reports whether any field is set. A partial block is enabled too,
// so validation fails it at startup rather than it silently doing nothing.
func (c Config) Enabled() bool {
	return c.URL != "" || c.ClientID != "" || c.ClientSecret != "" || c.Timeout != 0 || c.CacheTTL != 0
}

// LogValue keeps slog from reflecting over the secret.
func (c Config) LogValue() slog.Value {
	return slog.GroupValue(
		slog.String("url", c.URL),
		slog.String("client_id", c.ClientID),
		slog.Duration("timeout", c.Timeout),
		slog.Duration("cache_ttl", c.CacheTTL),
	)
}

// Validate reports the first problem. No error names the URL: it may carry
// credentials.
func (c Config) Validate() error {
	if c.URL == "" {
		return errors.New("purchase_lookup.url is required")
	}
	u, err := url.Parse(c.URL)
	if err != nil {
		return errors.New("purchase_lookup.url is not a valid URL")
	}
	if u.User != nil {
		return errors.New("purchase_lookup.url must not carry userinfo; use client_id and client_secret")
	}
	if u.Host == "" {
		return errors.New("purchase_lookup.url has no host")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return errors.New("purchase_lookup.url must not carry a query or fragment")
	}
	if u.Scheme != "https" && (u.Scheme != "http" || !isLoopback(u.Hostname())) {
		return errors.New("purchase_lookup.url must be https (plain http only on loopback)")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return errors.New("purchase_lookup.client_id and purchase_lookup.client_secret are required")
	}
	if c.Timeout < 0 || c.Timeout > maxDuration {
		return fmt.Errorf("purchase_lookup.timeout must be between 0 and %s", maxDuration)
	}
	if c.CacheTTL < 0 || c.CacheTTL > maxDuration {
		return fmt.Errorf("purchase_lookup.cache_ttl must be between 0 and %s", maxDuration)
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
