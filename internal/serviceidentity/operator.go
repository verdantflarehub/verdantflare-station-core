package serviceidentity

import (
	"context"
	"encoding/hex"
	"io"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

// OperatorRequest is validated controlled input, not an HTTP request or a user
// identity. Only the receiver database operator may execute it.
type OperatorRequest struct {
	station, receiver, action string
	enrollment                Enrollment
}

func ReadOperatorRequest(reader io.Reader, station, receiver string) (*OperatorRequest, error) {
	id, err := uuid.Parse(station)
	if reader == nil || err != nil || id.Version() != 7 || id.String() != station || (receiver != "core" && receiver != "studio") {
		return nil, ErrInvalid
	}
	var in struct {
		SchemaVersion int        `json:"schema_version"`
		Receiver      string     `json:"receiver"`
		StationID     string     `json:"station_id"`
		Action        string     `json:"action"`
		KeyID         string     `json:"key_id"`
		TokenSHA256   string     `json:"token_sha256,omitempty"`
		NotBefore     *time.Time `json:"not_before,omitempty"`
		ExpiresAt     *time.Time `json:"expires_at,omitempty"`
		Routes        []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes,omitempty"`
	}
	if strictjson.Decode(reader, 16<<10, &in) != nil || in.SchemaVersion != 1 || in.Receiver != receiver || in.StationID != station || !keyIDPattern.MatchString(in.KeyID) {
		return nil, ErrInvalid
	}
	op := &OperatorRequest{station: station, receiver: receiver, action: in.Action, enrollment: Enrollment{KeyID: in.KeyID}}
	if in.Action == "revoke" {
		if in.TokenSHA256 != "" || in.NotBefore != nil || in.ExpiresAt != nil || len(in.Routes) != 0 {
			return nil, ErrInvalid
		}
		return op, nil
	}
	if in.Action != "enroll" || len(in.TokenSHA256) != 64 || strings.ToLower(in.TokenSHA256) != in.TokenSHA256 || in.NotBefore == nil || in.ExpiresAt == nil || in.NotBefore.IsZero() || !in.ExpiresAt.After(*in.NotBefore) || in.ExpiresAt.Sub(*in.NotBefore) > 30*24*time.Hour || len(in.Routes) == 0 || len(in.Routes) > 32 {
		return nil, ErrInvalid
	}
	digest, err := hex.DecodeString(in.TokenSHA256)
	if err != nil {
		return nil, ErrInvalid
	}
	copy(op.enrollment.Digest[:], digest)
	if op.enrollment.Digest == [32]byte{} {
		return nil, ErrInvalid
	}
	op.enrollment.NotBefore, op.enrollment.ExpiresAt = *in.NotBefore, *in.ExpiresAt
	seen := map[Route]bool{}
	for _, item := range in.Routes {
		route := Route{item.Method, item.Path}
		if !allowedRoute(receiver, route) || seen[route] {
			return nil, ErrInvalid
		}
		seen[route] = true
		op.enrollment.Routes = append(op.enrollment.Routes, route)
	}
	return op, nil
}

// Apply delegates to the original receiver-bound transaction and its current
// rotation/revocation rules. It never creates a credential or a business user.
func (op *OperatorRequest) Apply(ctx context.Context, pool *pgxpool.Pool) error {
	if op == nil || ctx == nil || ctx.Err() != nil {
		return ErrInvalid
	}
	registry, err := New(pool, op.station, op.receiver)
	if err != nil {
		return err
	}
	switch op.action {
	case "enroll":
		return registry.Enroll(ctx, op.enrollment)
	case "revoke":
		return registry.Revoke(ctx, op.enrollment.KeyID)
	default:
		return ErrInvalid
	}
}
