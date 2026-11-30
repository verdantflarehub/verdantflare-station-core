package desktopoauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

// ContentCredentialResolution selects a handler, never an object permission or
// reusable identity. Both selected handlers must run their full authorization.
type ContentCredentialResolution struct {
	StationID string `json:"station_id"`
	Kind      string `json:"kind"`
}

// contentCredentialKind includes invalid/revoked records in the uniqueness
// check. An invalid credential in one namespace must not fall through to a
// valid credential in another namespace. No database lease crosses live checks.
func (s *GrantService) contentCredentialKind(ctx context.Context, hash []byte) (string, error) {
	var management, business int
	if err := s.pool.QueryRow(ctx, `SELECT
 (SELECT count(*) FROM station.sessions WHERE token_hash=$1),
 (SELECT count(*) FROM station.desktop_credentials WHERE token_hash=$1)`, hash).Scan(&management, &business); err != nil {
		return "", ErrConnectionUnavailable
	}
	if management == 1 && business == 0 {
		return "management", nil
	}
	if management == 0 && business == 1 {
		return "business_mcp", nil
	}
	return "", ErrGrantDenied
}

func (s *GrantService) ResolveContentCredential(ctx context.Context, in CredentialLocation) (ContentCredentialResolution, error) {
	var empty ContentCredentialResolution
	if s == nil || !opaqueValue(in.Token, 4096) || in.StationID != s.station {
		return empty, invalid()
	}
	if s.pool == nil {
		return empty, ErrConnectionUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	hash := sha256.Sum256([]byte(in.Token))
	kind, err := s.contentCredentialKind(ctx, hash[:])
	if err != nil {
		return empty, err
	}
	if kind == "business_mcp" {
		_, err = s.Locate(ctx, in)
	} else {
		// Me reuses the complete existing management session/MCP-token checks.
		// It does not require login/password dependencies or mint credentials.
		requestID, idErr := grantID()
		if idErr != nil {
			return empty, ErrConnectionUnavailable
		}
		admin := &identity.Service{Pool: s.pool, StationID: s.station}
		_, err = admin.Me(ctx, requestID, in.Token)
		var fault identity.Fault
		if errors.As(err, &fault) {
			err = ErrGrantDenied
		}
		if err != nil && !errors.Is(err, ErrGrantDenied) {
			err = ErrConnectionUnavailable
		}
	}
	if err != nil {
		return empty, err
	}
	after, err := s.contentCredentialKind(ctx, hash[:])
	if err != nil {
		return empty, err
	}
	if after != kind || ctx.Err() != nil {
		return empty, ErrGrantDenied
	}
	return ContentCredentialResolution{StationID: s.station, Kind: kind}, nil
}
