package operations

import (
	"context"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

type UpdateLogEntry struct {
	Preview       *Activity `json:"preview,omitempty"`
	Execution     *Activity `json:"execution,omitempty"`
	FinishedAt    time.Time `json:"finishedAt"`
	Result        string    `json:"result"`
	SourceVersion string    `json:"sourceVersion"`
	TargetVersion string    `json:"targetVersion"`
	ReasonCode    string    `json:"reasonCode"`
	InFlight      *int64    `json:"inFlight,omitempty"`
}

// Never return raw runtime diagnostics, which can contain infrastructure details.
func (e *UpdateLogEntry) setFailure(code, message string) {
	if e.Result != "failed" {
		return
	}
	if code == "CONFLICT" {
		prefix, _, _ := strings.Cut(message, ":")
		switch prefix {
		case "INSTALLATION_BUSY", "FORCE_IN_PROCESS", "FORCE_UNVERIFIABLE", "FORCE_UNSUPPORTED", "FORCE_BASIS_STALE":
			code = prefix
		}
	}
	switch code {
	case "INSTALLATION_BUSY":
		e.InFlight = (forceBasis{Action: "upgrade", Status: "failed", ErrorMessage: message}).inFlightCalls()
	case "FORCE_IN_PROCESS", "FORCE_UNVERIFIABLE", "FORCE_UNSUPPORTED", "FORCE_BASIS_STALE", "CONFLICT", "PERMISSION_DENIED", "OPERATION_TIMEOUT", "NOT_FOUND", "INVALID_ARGUMENT", "SERVICE_UNAVAILABLE", "INTERNAL":
	default:
		code = "UPGRADE_FAILED"
	}
	e.ReasonCode = code
}

const updateLogCutoff = `now() - interval '2160 hours'`

const updateLogSQL = `SELECT o.updated_at,o.status,COALESCE((
 SELECT p.app_version FROM station.app_operations p
 WHERE p.station_id=o.station_id AND p.organization_id=o.organization_id
 AND p.app_id=o.app_id AND p.installation_id=o.installation_id
 AND p.status='succeeded' AND p.action IN ('install','upgrade','rollback')
 AND p.updated_at < o.updated_at
 ORDER BY p.updated_at DESC,p.operation_id DESC LIMIT 1
),''),o.app_version,COALESCE(o.error_code,''),COALESCE(o.error_message,''),inputs.execution->'upgrade'->'preview',inputs.execution->'upgrade'->'execution'
FROM station.app_operations o
LEFT JOIN station.appcenter_operation_inputs inputs ON inputs.operation_id=o.operation_id
JOIN station.app_installations i ON i.installation_id=o.installation_id
 AND i.station_id=o.station_id AND i.organization_id=o.organization_id AND i.app_id=o.app_id
WHERE o.station_id=$1 AND o.organization_id=$2 AND o.app_id=$3
 AND i.state='installed' AND o.action='upgrade' AND o.status IN ('failed','succeeded')
 AND o.updated_at >= ` + updateLogCutoff + `
ORDER BY o.updated_at DESC,o.operation_id DESC LIMIT 10`

func (s *Service) UpdateLog(ctx context.Context, user identity.IdentityContext, appID string) ([]UpdateLogEntry, error) {
	if s == nil || !s.canViewAppCenter(user) {
		return nil, identity.Denied
	}
	if s.Pool == nil {
		return nil, appcenter.ErrUnavailable
	}
	rows, err := s.Pool.Query(ctx, updateLogSQL, s.StationID, user.OrganizationID, appID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	items := make([]UpdateLogEntry, 0)
	for rows.Next() {
		var e UpdateLogEntry
		var code, msg string
		if err := rows.Scan(&e.FinishedAt, &e.Result, &e.SourceVersion, &e.TargetVersion, &code, &msg, &e.Preview, &e.Execution); err != nil {
			return nil, err
		}
		e.setFailure(code, msg)
		items = append(items, e)
	}
	return items, rows.Err()
}
