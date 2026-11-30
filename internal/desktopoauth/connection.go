package desktopoauth

import (
	"bytes"
	"context"
	"errors"
	"regexp"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

var ErrConnectionDenied = errors.New("desktop connection denied")
var ErrConnectionUnavailable = errors.New("desktop connection unavailable")
var contextIdentifier = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

const connectionContextRoute = "/internal/identity/desktop-connections/context/v1"

// ConnectionContext is a service-authenticated snapshot, never a public user
// assertion. Confirmation and token exchange must each obtain a fresh snapshot
// and compare ALL fields with the one bound to their persistent transaction.
type ConnectionContext struct {
	ConnectionID       string `json:"connection_id"`
	StationID          string `json:"station_id"`
	OrganizationID     string `json:"organization_id"`
	OwnerUserID        string `json:"owner_user_id"`
	DeviceID           string `json:"device_id"`
	HostProductID      string `json:"host_product_id"`
	ScopeID            string `json:"scope_id"`
	Status             string `json:"status"`
	Revision           int64  `json:"connection_revision"`
	AuthorizationEpoch int64  `json:"authorization_epoch"`
	Resource           string `json:"resource"`
}
type ConnectionClient struct {
	transport *serviceidentity.Client
	station   string
	surface   Surface
}

func connectionIDValid(raw string) bool {
	id, e := uuid.Parse(raw)
	return e == nil && id.Version() == 7 && id.String() == raw
}
func NewConnectionClient(transport *serviceidentity.Client, station string, surface Surface) (*ConnectionClient, error) {
	if transport == nil || transport.Receiver() != "studio" || !connectionIDValid(station) || surface.origin == "" {
		return nil, ErrConnectionUnavailable
	}
	return &ConnectionClient{transport, station, surface}, nil
}
func (s *ConnectionClient) decode(raw []byte, id string) (ConnectionContext, error) {
	var out ConnectionContext
	if strictjson.Decode(bytes.NewReader(raw), 16<<10, &out) != nil {
		return ConnectionContext{}, ErrConnectionUnavailable
	}
	if !connectionIDValid(id) || out.ConnectionID != id || out.StationID != s.station || !connectionIDValid(out.OrganizationID) || !connectionIDValid(out.OwnerUserID) || !contextIdentifier.MatchString(out.DeviceID) || !contextIdentifier.MatchString(out.ScopeID) || out.Revision < 1 || out.AuthorizationEpoch < 1 || out.Resource != s.surface.origin+"/mcp/desktop/"+id {
		return ConnectionContext{}, ErrConnectionDenied
	}
	switch out.HostProductID {
	case "codex", "claude", "antigravity", "workbuddy", "deepseek":
	default:
		return ConnectionContext{}, ErrConnectionDenied
	}
	if out.Status != "active" {
		return ConnectionContext{}, ErrConnectionDenied
	}
	return out, nil
}

// Current fetches only a fixed internal HTTPS route. Any inactive/missing or
// differently scoped response denies issuance; dependencies never mean allow.
func (s *ConnectionClient) Current(ctx context.Context, id string) (ConnectionContext, error) {
	if !connectionIDValid(id) {
		return ConnectionContext{}, ErrConnectionDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	raw, e := s.transport.Call(ctx, connectionContextRoute, struct {
		StationID    string `json:"station_id"`
		ConnectionID string `json:"connection_id"`
	}{s.station, id})
	if e != nil {
		if errors.Is(e, serviceidentity.ErrDenied) {
			return ConnectionContext{}, ErrConnectionDenied
		}
		return ConnectionContext{}, ErrConnectionUnavailable
	}
	return s.decode(raw, id)
}
