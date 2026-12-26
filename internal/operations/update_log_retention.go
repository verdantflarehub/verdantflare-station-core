package operations

import "context"

// Inputs belong to their command. Remove both in a single statement so any
// concurrent reference or constraint failure rolls back the whole batch.
// Keep the last successful version before the window for sourceVersion, and
// the execution snapshots used to reconstruct Studio registration and Helm.
const pruneUpdateLogSQL = `WITH protected AS MATERIALIZED (
 SELECT baseline.operation_id AS source_id, helm.operation_id AS helm_id,
        registration.operation_id AS registration_id
 FROM station.app_installations i
 LEFT JOIN LATERAL (
   SELECT p.operation_id FROM station.app_operations p
   WHERE p.station_id=i.station_id AND p.organization_id=i.organization_id AND p.app_id=i.app_id
   AND p.installation_id=i.installation_id AND p.status='succeeded'
   AND p.action IN ('install','upgrade','rollback') AND p.updated_at < ` + updateLogCutoff + `
   ORDER BY p.updated_at DESC,p.operation_id DESC LIMIT 1
 ) baseline ON true
 LEFT JOIN LATERAL (
   SELECT p.operation_id FROM station.app_operations p
   JOIN station.appcenter_operation_inputs inp USING(operation_id)
   WHERE p.station_id=i.station_id AND p.organization_id=i.organization_id AND p.app_id=i.app_id
   AND (p.installation_id=i.installation_id OR p.installation_id IS NULL)
   AND p.action IN ('install','upgrade') AND (p.status='succeeded' OR i.state<>'installed')
   ORDER BY (p.status='succeeded') DESC,(p.app_version=i.app_version) DESC,p.updated_at DESC,p.operation_id DESC LIMIT 1
 ) helm ON true
 LEFT JOIN LATERAL (
   SELECT p.operation_id FROM station.app_operations p
   JOIN station.appcenter_operation_inputs inp USING(operation_id)
   WHERE p.station_id=i.station_id AND p.organization_id=i.organization_id AND p.app_id=i.app_id
   AND p.app_version=i.app_version AND p.status='succeeded' AND p.action IN ('install','upgrade')
   ORDER BY p.updated_at DESC,p.operation_id DESC LIMIT 1
 ) registration ON true
 WHERE i.station_id=$1 AND i.state<>'removed'
), candidates AS (
 SELECT o.operation_id
 FROM station.app_operations o
 WHERE o.station_id=$1 AND o.action='upgrade' AND o.status IN ('succeeded','failed')
 AND o.updated_at < ` + updateLogCutoff + `
 AND NOT EXISTS (SELECT 1 FROM station.app_installations i WHERE i.last_operation_id=o.operation_id)
 AND NOT EXISTS (SELECT 1 FROM station.preinstalled_operation_bindings b WHERE b.operation_id=o.operation_id)
 AND NOT EXISTS (SELECT 1 FROM station.app_operations f WHERE f.force_basis_operation_id=o.operation_id)
 AND NOT EXISTS (SELECT 1 FROM protected p WHERE o.operation_id IN (p.source_id,p.helm_id,p.registration_id))
 ORDER BY o.updated_at,o.operation_id LIMIT 100 FOR UPDATE OF o SKIP LOCKED
), removed_inputs AS (
 DELETE FROM station.appcenter_operation_inputs inp USING candidates c WHERE inp.operation_id=c.operation_id
)
DELETE FROM station.app_operations o USING candidates c WHERE o.operation_id=c.operation_id`

func (s *Service) pruneUpdateLog(ctx context.Context) (int64, error) {
	tag, err := s.Pool.Exec(ctx, pruneUpdateLogSQL, s.StationID)
	return tag.RowsAffected(), err
}
