package identity

import (
	"bytes"
	"context"
	"encoding/hex"
	"strings"
	"time"
	"unicode"

	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const (
	OAuthInvalidMetadata Fault = "invalid_client_metadata"
	OAuthInvalidRedirect Fault = "invalid_redirect_uri"
	OAuthRateLimited     Fault = "registration_rate_limited"
)

type NativeMetadata struct {
	Name        *string  `json:"client_name,omitempty"`
	Application *string  `json:"application_type,omitempty"`
	Redirects   []string `json:"redirect_uris"`
	Responses   []string `json:"response_types"`
	Grants      []string `json:"grant_types"`
	AuthMethod  string   `json:"token_endpoint_auth_method"`
	Scope       *string  `json:"scope,omitempty"`
}
type NativeRegistration struct {
	NativeMetadata
	ClientID string `json:"client_id"`
	IssuedAt int64  `json:"client_id_issued_at"`
}

// Reserve before parsing so even malformed anonymous attempts consume capacity.
// sourceKey is the Studio ingress HMAC, never a caller-selected header.
func (o *SiteOAuth) reserveRegistration(ctx context.Context, sourceKey string) error {
	if len(sourceKey) != 64 {
		return Invalid
	}
	source, err := hex.DecodeString(sourceKey)
	if err != nil {
		return Invalid
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(2026121701)"); err != nil {
		return err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return err
	}
	if _, err = tx.Exec(ctx, `DELETE FROM station.mcp_oauth_registration_attempts WHERE attempted_at<=$1`, now.Add(-time.Hour)); err != nil {
		return err
	}
	var minute, hour, site int
	err = tx.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM station.mcp_oauth_registration_attempts WHERE source_key=$1 AND attempted_at>$2),
 (SELECT count(*) FROM station.mcp_oauth_registration_attempts WHERE source_key=$1),
 (SELECT count(*) FROM station.mcp_oauth_registration_attempts WHERE attempted_at>$2)`, source, now.Add(-time.Minute)).Scan(&minute, &hour, &site)
	if err != nil {
		return err
	}
	if minute >= 10 || hour >= 60 || site >= 300 {
		return OAuthRateLimited
	}
	if _, err = tx.Exec(ctx, `INSERT INTO station.mcp_oauth_registration_attempts(source_key,attempted_at) VALUES($1,$2)`, source, now); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

// Display hints are untrusted. Do not persist, fetch or reflect them.
func parseNativeMetadata(raw []byte) (NativeMetadata, error) {
	var wire struct {
		NativeMetadata
		ClientURI       *string   `json:"client_uri,omitempty"`
		LogoURI         *string   `json:"logo_uri,omitempty"`
		PolicyURI       *string   `json:"policy_uri,omitempty"`
		TOSURI          *string   `json:"tos_uri,omitempty"`
		SoftwareID      *string   `json:"software_id,omitempty"`
		SoftwareVersion *string   `json:"software_version,omitempty"`
		Contacts        *[]string `json:"contacts,omitempty"`
	}
	if strictjson.Decode(bytes.NewReader(raw), 16<<10, &wire) != nil {
		return NativeMetadata{}, OAuthInvalidMetadata
	}
	for _, v := range []*string{wire.ClientURI, wire.LogoURI, wire.PolicyURI, wire.TOSURI, wire.SoftwareID, wire.SoftwareVersion} {
		if v != nil && (len(*v) > 1024 || strings.IndexFunc(*v, unicode.IsControl) >= 0) {
			return NativeMetadata{}, OAuthInvalidMetadata
		}
	}
	if wire.Contacts != nil {
		if len(*wire.Contacts) > 8 {
			return NativeMetadata{}, OAuthInvalidMetadata
		}
		for _, v := range *wire.Contacts {
			if len(v) > 254 || strings.IndexFunc(v, unicode.IsControl) >= 0 {
				return NativeMetadata{}, OAuthInvalidMetadata
			}
		}
	}
	return wire.NativeMetadata, nil
}
func (o *SiteOAuth) Register(ctx context.Context, sourceKey string, raw []byte) (NativeRegistration, error) {
	var empty NativeRegistration
	if err := o.reserveRegistration(ctx, sourceKey); err != nil {
		return empty, err
	}
	m, parseErr := parseNativeMetadata(raw)
	if parseErr != nil ||
		m.AuthMethod != "none" || len(m.Responses) != 1 || m.Responses[0] != "code" ||
		(m.Application != nil && *m.Application != "native") {
		return empty, OAuthInvalidMetadata
	}
	if len(m.Redirects) != 1 || o.callbackClass(m.Redirects[0]) == "" {
		return empty, OAuthInvalidRedirect
	}
	var code, refresh bool
	for _, g := range m.Grants {
		switch {
		case g == "authorization_code" && !code:
			code = true
		case g == "refresh_token" && !refresh:
			refresh = true
		default:
			return empty, OAuthInvalidMetadata
		}
	}
	if !code {
		return empty, OAuthInvalidMetadata
	}
	name := ""
	if m.Name != nil {
		name = *m.Name
	}
	scope := "vf:mcp"
	if m.Scope != nil && *m.Scope != "" && *m.Scope != scope {
		return empty, OAuthInvalidScope
	}
	m.Scope = &scope
	id, issued, err := o.registerNative(ctx, name, m.Redirects[0], refresh)
	if err != nil {
		return empty, err
	}
	return NativeRegistration{m, id, issued.Unix()}, nil
}
