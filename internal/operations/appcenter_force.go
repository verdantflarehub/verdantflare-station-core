package operations

import (
	"context"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

// ErrForceBasisStale rejects a force upgrade whose referenced failed upgrade
// is no longer the latest finished operation, targets another version, or was
// already used by another force upgrade.
var ErrForceBasisStale = errors.New("FORCE_BASIS_STALE")

// Image MCP keeps its own admission drain protocol and has no force mode.
const forceUpgradeExcludedApp = "image-mcp"

var forceInFlightCalls = regexp.MustCompile(`\b([0-9]{1,15}) in-flight calls\b`)

// forceBasis is a private projection of one terminal operation. Latest means
// it is the installation's last bound operation (operations are serialized
// per app, so the last bound terminal operation is the latest finished one).
type forceBasis struct {
	OperationID, OrganizationID, StationID, AppID, InstallationID string
	Action, Status, ErrorCode, ErrorMessage, AppVersion           string
	FinishedAt                                                    time.Time
	Latest, Referenced                                            bool
}

const forceBasisColumns = `o.operation_id::text,o.organization_id::text,o.station_id::text,o.app_id,COALESCE(o.installation_id::text,''),
 o.action,o.status,COALESCE(o.error_code,''),COALESCE(o.error_message,''),o.app_version,o.updated_at,
 COALESCE(i.last_operation_id=o.operation_id,false),
 EXISTS(SELECT 1 FROM station.app_operations f WHERE f.force_basis_operation_id=o.operation_id)`

func scanForceBasis(row pgx.Row) (forceBasis, error) {
	var b forceBasis
	err := row.Scan(&b.OperationID, &b.OrganizationID, &b.StationID, &b.AppID, &b.InstallationID, &b.Action, &b.Status, &b.ErrorCode, &b.ErrorMessage, &b.AppVersion, &b.FinishedAt, &b.Latest, &b.Referenced)
	return b, err
}

// usable applies design 5.2 / 10.2 to one terminal operation.
func (b forceBasis) usable(organizationID, stationID, appID, installationID, targetVersion string) bool {
	return b.OperationID != "" && b.OrganizationID == organizationID && b.StationID == stationID && b.AppID == appID &&
		b.AppID != forceUpgradeExcludedApp && b.InstallationID == installationID && b.InstallationID != "" &&
		b.Action == "upgrade" && b.Status == "failed" && b.ErrorCode == "CONFLICT" && strings.HasPrefix(b.ErrorMessage, "INSTALLATION_BUSY") &&
		b.AppVersion == targetVersion && b.Latest && !b.Referenced
}

// inFlightCalls parses "N in-flight calls" from the Runtime failure message.
func (b forceBasis) inFlightCalls() *int64 {
	m := forceInFlightCalls.FindStringSubmatch(b.ErrorMessage)
	if m == nil {
		return nil
	}
	n, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return nil
	}
	return &n
}

// validateForceBasis runs under the Station/App advisory lock and the
// installation row lock taken by validateAppCenterInstallation.
func validateForceBasis(ctx context.Context, tx pgx.Tx, actor identity.IdentityContext, in AppCenterCommand, installed *Installation) error {
	if in.Expected.ForceBasisOperationID == nil {
		return nil
	}
	if in.Command.Action != "upgrade" || installed == nil {
		return identity.Invalid
	}
	if in.Command.AppID == forceUpgradeExcludedApp {
		return ErrAppCenterUnsupported
	}
	b, err := scanForceBasis(tx.QueryRow(ctx, `SELECT `+forceBasisColumns+` FROM station.app_operations o
 LEFT JOIN station.app_installations i ON i.installation_id=o.installation_id WHERE o.operation_id=$1`, *in.Expected.ForceBasisOperationID))
	if errors.Is(err, pgx.ErrNoRows) {
		return ErrForceBasisStale
	}
	if err != nil {
		return err
	}
	return checkForceBasis(b, actor, in, installed)
}

func checkForceBasis(b forceBasis, actor identity.IdentityContext, in AppCenterCommand, installed *Installation) error {
	if in.Expected.ForceBasisOperationID == nil || b.OperationID != *in.Expected.ForceBasisOperationID ||
		!b.usable(actor.OrganizationID, in.Command.StationID, in.Command.AppID, installed.InstallationID, in.Command.AppVersion) {
		return ErrForceBasisStale
	}
	return nil
}

func forceBasisConflict(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505" && pgErr.ConstraintName == "app_operations_force_basis"
}

// readForceBases returns the last bound operation of every installed
// installation in scope whose last operation is a failed upgrade.
func readForceBases(ctx context.Context, tx pgx.Tx, stationID, organizationID string) (map[string]forceBasis, error) {
	rows, err := tx.Query(ctx, `SELECT `+forceBasisColumns+` FROM station.app_installations i
 JOIN station.app_operations o ON o.operation_id=i.last_operation_id
 WHERE i.station_id=$1 AND i.organization_id=$2 AND i.state='installed' AND o.action='upgrade' AND o.status='failed'
 ORDER BY i.installation_id LIMIT 1001`, stationID, organizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]forceBasis{}
	for rows.Next() {
		b, err := scanForceBasis(rows)
		if err != nil {
			return nil, err
		}
		out[b.InstallationID] = b
	}
	if len(out) > 1000 {
		return nil, appcenter.ErrLimit
	}
	return out, rows.Err()
}

// projectForceUpgrade appends a force_upgrade candidate mirroring the enabled
// upgrade candidate when the installation's latest finished operation is a
// usable INSTALLATION_BUSY failure for the same target version.
func projectForceUpgrade(actor identity.IdentityContext, fact *appcenter.Fact, bases map[string]forceBasis, upgradeSchema int) {
	if fact == nil || fact.Installation == nil || fact.Installation.State != "installed" || fact.AppID == forceUpgradeExcludedApp || upgradeSchema != 2 {
		return
	}
	b, ok := bases[fact.Installation.InstallationID]
	if !ok {
		return
	}
	for _, c := range fact.Lifecycle.Candidates {
		if c.Kind == "force_upgrade" {
			return
		}
	}
	for _, c := range fact.Lifecycle.Candidates {
		if c.Kind != "upgrade" || !c.Enabled || c.ReleaseDigest == nil {
			continue
		}
		if !b.usable(actor.OrganizationID, actor.StationID, fact.AppID, fact.Installation.InstallationID, c.AppVersion) {
			return
		}
		at := b.FinishedAt.UTC()
		c.Kind = "force_upgrade"
		c.ForceBasisOperationID = appcenter.Text(b.OperationID)
		c.FailedAt = &at
		c.InFlightCalls = b.inFlightCalls()
		fact.Lifecycle.Candidates = append(fact.Lifecycle.Candidates, c)
		return
	}
}

func forceAuditDetails(in AppCenterCommand, installationID string, execution AppCenterExecution) map[string]string {
	return map[string]string{
		"installationId":        installationID,
		"appVersion":            in.Command.AppVersion,
		"releaseDigest":         execution.ReleaseDigest,
		"packageDigest":         execution.TemplateDigest,
		"forceBasisOperationId": *in.Expected.ForceBasisOperationID,
		"idempotencyKey":        in.Command.IdempotencyKey,
	}
}
