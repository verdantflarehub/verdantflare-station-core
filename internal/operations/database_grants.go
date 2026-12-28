package operations

import (
	"context"
	"errors"
	"github.com/jackc/pgx/v5"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

const hasGrantSQL = `SELECT EXISTS(SELECT 1 FROM station.app_resource_grants WHERE installation_id=$1 AND permission='database' AND revoked_at IS NULL)`

func saveDatabaseGrant(ctx context.Context, tx pgx.Tx, id, user string) error {
	_, err := tx.Exec(ctx, `INSERT INTO station.app_resource_grants(installation_id,permission,scope,granted_by)
 VALUES($1,'database','own.readwrite',$2) ON CONFLICT DO NOTHING`, id, user)
	return err
}

func (s *Service) databaseRequested(app, version string) bool {
	if s.Catalog != nil {
		for _, entry := range s.Catalog.Entries() {
			if entry.AppID == app && entry.Version == version {
				return entry.DatabaseTasks
			}
		}
	}
	return false
}

func (s *Service) provisionGranted(ctx context.Context, tx pgx.Tx, id, app, action string) error {
	if id == "" || (action != "install" && action != "upgrade") {
		return nil
	}
	var allowed bool
	if err := tx.QueryRow(ctx, hasGrantSQL, id).Scan(&allowed); err != nil {
		return err
	}
	if !allowed {
		return nil
	}
	return s.prepareOperatorDatabase(ctx, app, action, false)
}

func (s *Service) revokeRemoved(ctx context.Context, tx pgx.Tx, id, operation, app string, purge bool) error {
	var current string
	err := tx.QueryRow(ctx, `SELECT installation_id::text FROM station.app_installations WHERE installation_id=$1 AND last_operation_id=$2 AND app_id=$3 AND station_id=$4 AND state<>'removed' FOR UPDATE`, id, operation, app, s.StationID).Scan(&current)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE station.app_resource_grants SET revoked_at=now() WHERE installation_id=$1 AND permission='database' AND revoked_at IS NULL`, id)
	if err != nil || tag.RowsAffected() == 0 {
		return err
	}
	if transactional, ok := s.OperatorDB.(interface {
		RevokeInTx(context.Context, pgx.Tx, string, bool) error
	}); ok {
		return transactional.RevokeInTx(ctx, tx, app, purge)
	}
	return s.prepareOperatorDatabase(ctx, app, "delete", purge)
}

type DatabaseAccess struct {
	AppID     string `json:"appId"`
	Version   string `json:"version"`
	Installed bool   `json:"installed"`
	Granted   bool   `json:"granted"`
	Requested bool   `json:"requested"`
	Purpose   string `json:"purpose"`
}

const taskPurpose = "保存和查询任务记录"

func (s *Service) DatabaseAccessList(ctx context.Context, u identity.IdentityContext) ([]DatabaseAccess, error) {
	rows, err := s.Pool.Query(ctx, `SELECT i.app_id,i.app_version,g.installation_id IS NOT NULL FROM station.app_installations i
 LEFT JOIN station.app_resource_grants g ON g.installation_id=i.installation_id AND g.permission='database' AND g.revoked_at IS NULL
 WHERE i.station_id=$1 AND i.organization_id=$2 AND i.state='installed' ORDER BY i.app_id`, s.StationID, u.OrganizationID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	result := []DatabaseAccess{}
	indices := map[string]int{}
	for rows.Next() {
		a := DatabaseAccess{Installed: true, Purpose: "未声明用途"}
		if err = rows.Scan(&a.AppID, &a.Version, &a.Granted); err != nil {
			return nil, err
		}
		indices[a.AppID] = len(result)
		result = append(result, a)
	}
	if err = rows.Err(); err != nil {
		return nil, err
	}
	if s.Catalog != nil {
		for _, entry := range s.Catalog.Entries() {
			if !entry.DatabaseTasks {
				continue
			}
			i, found := indices[entry.AppID]
			if found {
				result[i].Requested = true
				result[i].Purpose = taskPurpose
				result[i].Version = entry.Version
				continue
			}
			result = append(result, DatabaseAccess{AppID: entry.AppID, Version: entry.Version, Requested: true, Purpose: taskPurpose})
		}
	}
	return result, nil
}

func (s *Service) RepairDatabase(ctx context.Context, u identity.IdentityContext, app string) error {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, s.StationID+":"+app); err != nil {
		return err
	}
	var id string
	err = tx.QueryRow(ctx, `SELECT installation_id::text FROM station.app_installations i
 WHERE app_id=$1 AND station_id=$2 AND organization_id=$3 AND state='installed'
 AND NOT EXISTS(SELECT 1 FROM station.app_operations o WHERE o.installation_id=i.installation_id AND status IN ('accepted','running')) FOR UPDATE`, app, s.StationID, u.OrganizationID).Scan(&id)
	if err != nil {
		return err
	}
	if err = saveDatabaseGrant(ctx, tx, id, u.UserID); err != nil {
		return err
	}
	if err = s.prepareOperatorDatabase(ctx, app, "install", false); err != nil {
		return err
	}
	return tx.Commit(ctx)
}

func DatabaseFailure(err error) string {
	if errors.Is(err, pgx.ErrNoRows) {
		return "应用未安装或正在执行其他操作"
	}
	switch err.Error() {
	case "application database login failed", "application database write denied", "application database read failed", "application schema create denied", "database probe unavailable":
		return err.Error()
	}
	return "无法完成数据库授权，请检查数据库及凭据服务"
}
