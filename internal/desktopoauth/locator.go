package desktopoauth

import (
	"context"
	"crypto/sha256"
	"time"
)

// CredentialLocation is a service-only secret input for shared content paths
// that do not carry a connection ID. A lookup never bypasses live introspection.
type CredentialLocation struct {
	Token     string `json:"token"`
	StationID string `json:"station_id"`
}

func (s *GrantService) Locate(ctx context.Context, in CredentialLocation) (CredentialPrincipal, error) {
	var empty CredentialPrincipal
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	if !opaqueValue(in.Token, 4096) || in.StationID != s.station {
		return empty, invalid()
	}
	hash := sha256.Sum256([]byte(in.Token))
	fact, err := s.credential(ctx, s.pool, hash[:], false)
	if err != nil {
		return empty, err
	}
	bound := fact.principal
	if bound.Kind != "business_mcp" || bound.StationID != s.station ||
		!connectionIDValid(bound.ConnectionID) || bound.Resource != s.surface.origin+"/mcp/desktop/"+bound.ConnectionID ||
		bound.HostProductID != "workbuddy" || !supportedConnectionScope(bound.ScopeID) ||
		(fact.state != "current" && fact.state != "replacement") || !bound.ExpiresAt.After(time.Now()) {
		return empty, ErrGrantDenied
	}
	// The initial read only supplies coordinates. Introspect re-reads the token,
	// original browser, provider, connection, local membership and revoke floor.
	out, err := s.Introspect(ctx, CredentialIntrospection{in.Token, s.station, bound.ConnectionID, bound.Resource, bound.ScopeID})
	if err != nil {
		return empty, err
	}
	// Browser validity may shorten the returned lifetime; no other fact may
	// change between lookup and the complete live authorization check.
	until := out.ExpiresAt
	out.ExpiresAt = bound.ExpiresAt
	if out != bound || until.After(bound.ExpiresAt) || !until.After(time.Now()) {
		return empty, ErrGrantDenied
	}
	out.ExpiresAt = until
	return out, nil
}
