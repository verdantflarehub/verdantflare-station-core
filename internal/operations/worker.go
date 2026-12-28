package operations

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/verdantflarehub/verdantflare-station-core/internal/releasebinding"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// DispatchOne holds a Core row lock until the observed Runtime result is recorded.
// A failed/lost RPC leaves the original operation available for reconciliation.
func (s *Service) DispatchOne(ctx context.Context, client pb.AppRuntimeClient) (bool, error) {
	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(context.Background())
	in := &pb.AppRequest{}
	var bindingRaw []byte
	var currentPhase string
	var purgeData bool
	var prevDownloaded int64
	var acceptedAt, deadlineAt, downloadProgressAt *time.Time
	err = tx.QueryRow(ctx, `SELECT operation_id::text,request_id,user_id::text,organization_id::text,station_id::text,app_id,app_version,action,phase,downloaded_bytes,accepted_at,deadline_at,download_progress_at,expected_workload_uid,(SELECT binding FROM station.preinstalled_operation_bindings b WHERE b.operation_id=station.app_operations.operation_id),COALESCE(installation_id::text,''),purge_data FROM station.app_operations WHERE station_id=$1 AND status IN ('accepted','running') ORDER BY updated_at,operation_id LIMIT 1 FOR UPDATE SKIP LOCKED`, s.StationID).Scan(&in.OperationId, &in.RequestId, &in.UserId, &in.OrganizationId, &in.StationId, &in.AppId, &in.AppVersion, &in.Action, &currentPhase, &prevDownloaded, &acceptedAt, &deadlineAt, &downloadProgressAt, &in.ExpectedWorkloadUid, &bindingRaw, &in.InstallationId, &purgeData)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	var preparedRaw, executionRaw, requestHash []byte
	var idempotencyKey, forceBasisID string
	err = tx.QueryRow(ctx, `SELECT i.prepared,i.execution,o.request_hash,o.idempotency_key,COALESCE(o.force_basis_operation_id::text,'') FROM station.appcenter_operation_inputs i JOIN station.app_operations o USING(operation_id) WHERE i.operation_id=$1`, in.OperationId).Scan(&preparedRaw, &executionRaw, &requestHash, &idempotencyKey, &forceBasisID)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return true, err
	}
	constrained := err == nil
	var bound *pb.AppCenterRequest
	if constrained && s.AppCenterRuntime == nil {
		return postponeDispatch(ctx, tx, in.OperationId, ErrAppCenterDispatch)
	}
	if constrained {
		if len(bindingRaw) != 0 {
			return postponeDispatch(ctx, tx, in.OperationId, ErrAppCenterBinding)
		}
		bound, err = appCenterDispatchInput(in, preparedRaw, executionRaw, requestHash, idempotencyKey)
		if err == nil && bound.Guard.ForceBasisOperationId != forceBasisID {
			// The durable column and the hash-bound prepared input must agree.
			err = ErrAppCenterBinding
		}
		if err != nil {
			return postponeDispatch(ctx, tx, in.OperationId, err)
		}
	}
	if len(bindingRaw) > 0 {
		var binding releasebinding.Binding
		if json.Unmarshal(bindingRaw, &binding) != nil || !binding.Valid() || binding.AppID != in.AppId || binding.AppVersion != in.AppVersion {
			return true, errors.New("invalid preinstalled operation binding")
		}
		in.PreinstalledRelease = &pb.PreinstalledRelease{ReleaseRef: binding.ReleaseRef, PackageDigest: binding.PackageDigest, ChartDigest: binding.ChartDigest, TemplateDigest: binding.TemplateDigest}
	}
	var progress *pb.AppProgress
	var callErr error
	isTimeout := false
	now := time.Now().UTC()
	if operationExpired(in.OperationId, in.Action, currentPhase, deadlineAt, downloadProgressAt, now) {
		progress = timeoutFailureProgress(in.OperationId, currentPhase)
		isTimeout = true
	} else {
		if err := s.prepareOperatorDatabase(ctx, in.AppId, in.Action, false); err != nil {
			return postponeDispatch(ctx, tx, in.OperationId, err)
		}
		callCtx, cancel := context.WithTimeout(ctx, 8*time.Second)
		defer cancel()
		if constrained {
			progress, callErr = s.AppCenterRuntime.ReconcileBound(callCtx, bound)
		} else {
			progress, callErr = client.Reconcile(callCtx, in)
		}
		if callErr != nil {
			switch status.Code(callErr) {
			case codes.InvalidArgument, codes.PermissionDenied, codes.AlreadyExists, codes.FailedPrecondition:
				code := "INVALID_ARGUMENT"
				message := "Runtime rejected the command or execution template; check registered application version"
				if status.Code(callErr) == codes.AlreadyExists {
					code = "CONFLICT"
				}
				if status.Code(callErr) == codes.PermissionDenied {
					code = "PERMISSION_DENIED"
				}
				progress = &pb.AppProgress{OperationId: in.OperationId, Status: "failed", Phase: "checking", ErrorCode: code, ErrorMessage: message}
			default:
				if operationExpired(in.OperationId, in.Action, currentPhase, deadlineAt, downloadProgressAt, time.Now().UTC()) {
					progress = timeoutFailureProgress(in.OperationId, currentPhase)
					isTimeout = true
				} else {
					// Touch only scheduling time so one offline/slow app cannot starve the queue.
					return postponeDispatch(ctx, tx, in.OperationId, callErr)
				}
			}
		}
	}
	progress = normalizeRuntimeProgress(progress)
	if progress == nil || progress.OperationId != in.OperationId || !validProgress(progress) {
		return true, errors.New("invalid runtime progress")
	}
	// Purge only after Runtime confirms workload removal, never while an
	// unsuccessful uninstall could leave a live workload using the schema.
	if progress.Status == "succeeded" && in.Action == "delete" && purgeData {
		if err := s.prepareOperatorDatabase(ctx, in.AppId, in.Action, true); err != nil {
			return postponeDispatch(ctx, tx, in.OperationId, err)
		}
	}
	nextDownloadProgressAt := downloadProgressAt
	if progress.Status == "running" && progress.Phase == "downloading" {
		if currentPhase != "downloading" || progress.DownloadedBytes > prevDownloaded || nextDownloadProgressAt == nil {
			t := time.Now().UTC()
			nextDownloadProgressAt = &t
		}
	}
	var tag interface{ RowsAffected() int64 }
	if isTimeout {
		tag, err = tx.Exec(ctx, `UPDATE station.app_operations SET status=$2,phase=$3,downloaded_bytes=$4,total_bytes=$5,error_code=NULLIF($6,''),error_message=NULLIF($7,''),updated_at=now() WHERE operation_id=$1 AND status IN ('accepted','running')`, in.OperationId, progress.Status, progress.Phase, progress.DownloadedBytes, progress.TotalBytes, progress.ErrorCode, progress.ErrorMessage)
	} else {
		// Drop late Runtime progress once the persisted deadline has passed.
		tag, err = tx.Exec(ctx, `UPDATE station.app_operations SET status=$2,phase=$3,downloaded_bytes=$4,total_bytes=$5,download_progress_at=$6,error_code=NULLIF($7,''),error_message=NULLIF($8,''),updated_at=now() WHERE operation_id=$1 AND status IN ('accepted','running') AND (deadline_at IS NULL OR deadline_at > now())`, in.OperationId, progress.Status, progress.Phase, progress.DownloadedBytes, progress.TotalBytes, nextDownloadProgressAt, progress.ErrorCode, progress.ErrorMessage)
	}
	if err != nil {
		return true, err
	}
	if tag.RowsAffected() == 0 {
		// Operation already finalized or deadline elapsed before commit; drop late progress.
		return true, tx.Commit(ctx)
	}
	if bound != nil && bound.Guard.SchemaVersion == 7 && progress.Activity != nil {
		raw, _ := json.Marshal(activityOf(progress.Activity))
		if _, err = tx.Exec(ctx, `UPDATE station.appcenter_operation_inputs SET execution=jsonb_set(execution,'{upgrade,execution}',$2::jsonb) WHERE operation_id=$1`, in.OperationId, raw); err != nil {
			return true, err
		}
	}
	if err = recordInstallationProgress(ctx, tx, in.OperationId, in.Action, progress.Status); err != nil {
		return true, err
	}
	if err = tx.Commit(ctx); err != nil {
		return true, err
	}
	s.notifyOperationUpdate(Operation{
		RequestID:          in.RequestId,
		OperationID:        in.OperationId,
		OrganizationID:     in.OrganizationId,
		StationID:          in.StationId,
		AppID:              in.AppId,
		AppVersion:         in.AppVersion,
		Action:             in.Action,
		Status:             progress.Status,
		Phase:              progress.Phase,
		AcceptedAt:         acceptedAt,
		DeadlineAt:         deadlineAt,
		DownloadProgressAt: nextDownloadProgressAt,
		Download: struct {
			DownloadedBytes int64    `json:"downloaded_bytes"`
			TotalBytes      *int64   `json:"total_bytes"`
			Percent         *float64 `json:"percent"`
		}{DownloadedBytes: progress.DownloadedBytes, TotalBytes: progress.TotalBytes},
		UpdatedAt: time.Now().UTC(),
	})
	return true, nil
}

func operationDeadline(action string) time.Duration {
	switch action {
	case "stop":
		return 60 * time.Second
	case "delete":
		return 120 * time.Second
	case "start", "restart":
		return 180 * time.Second
	default:
		return 30 * time.Minute
	}
}

func operationTimedOut(operationID, action string, now time.Time) bool {
	id, err := uuid.Parse(operationID)
	if err != nil || id.Version() != 7 {
		return false
	}
	sec, nsec := id.Time().UnixTime()
	created := time.Unix(sec, nsec).UTC()
	return now.Sub(created) > operationDeadline(action)
}

func safeFailurePhase(phase string) string {
	switch phase {
	case "checking", "downloading", "verifying", "installing", "starting", "warming", "stopping", "deleting":
		return phase
	default:
		return "checking"
	}
}

const downloadStallTimeout = 120 * time.Second

func operationExpired(operationID, action, phase string, deadlineAt, downloadProgressAt *time.Time, now time.Time) bool {
	if phase == "downloading" && downloadProgressAt != nil && now.After(downloadProgressAt.Add(downloadStallTimeout)) {
		return true
	}
	if deadlineAt != nil {
		return !now.Before(*deadlineAt)
	}
	return operationTimedOut(operationID, action, now)
}

func timeoutFailureProgress(operationID, currentPhase string) *pb.AppProgress {
	return &pb.AppProgress{
		OperationId:  operationID,
		Status:       "failed",
		Phase:        safeFailurePhase(currentPhase),
		ErrorCode:    "OPERATION_TIMEOUT",
		ErrorMessage: "operation timed out waiting for runtime completion",
	}
}

func (s *Service) notifyOperationUpdate(op Operation) {
	if s == nil {
		return
	}
	if op.Status == "succeeded" || op.Status == "failed" {
		if s.OnOperationTerminal != nil {
			s.OnOperationTerminal(op)
		}
		return
	}
	if op.Status == "running" && s.OnOperationProgress != nil {
		s.OnOperationProgress(op)
	}
}

// SweepExpired transitions overdue active operations to failed/OPERATION_TIMEOUT
// independently of SSE subscribers or Runtime RPC availability.
func (s *Service) SweepExpired(ctx context.Context) (int, error) {
	if s == nil || s.Pool == nil {
		return 0, nil
	}
	swept := 0
	for {
		tx, err := s.Pool.Begin(ctx)
		if err != nil {
			return swept, err
		}
		var op Operation
		err = tx.QueryRow(ctx, `SELECT operation_id::text,request_id,organization_id::text,station_id::text,app_id,app_version,action,phase,accepted_at,deadline_at,download_progress_at
 FROM station.app_operations
 WHERE station_id=$1
   AND status IN ('accepted','running')
   AND (
     (deadline_at IS NOT NULL AND deadline_at <= now())
     OR (phase = 'downloading' AND download_progress_at IS NOT NULL AND download_progress_at + interval '120 seconds' <= now())
   )
 ORDER BY deadline_at NULLS LAST, operation_id
 LIMIT 1
 FOR UPDATE SKIP LOCKED`, s.StationID).Scan(&op.OperationID, &op.RequestID, &op.OrganizationID, &op.StationID, &op.AppID, &op.AppVersion, &op.Action, &op.Phase, &op.AcceptedAt, &op.DeadlineAt, &op.DownloadProgressAt)
		if errors.Is(err, pgx.ErrNoRows) {
			_ = tx.Rollback(context.Background())
			return swept, nil
		}
		if err != nil {
			_ = tx.Rollback(context.Background())
			return swept, err
		}
		phase := safeFailurePhase(op.Phase)
		tag, err := tx.Exec(ctx, `UPDATE station.app_operations SET status='failed',phase=$2,error_code='OPERATION_TIMEOUT',error_message='operation timed out waiting for runtime completion',updated_at=now() WHERE operation_id=$1 AND status IN ('accepted','running')`, op.OperationID, phase)
		if err != nil {
			_ = tx.Rollback(context.Background())
			return swept, err
		}
		if tag.RowsAffected() == 1 {
			if err = recordInstallationProgress(ctx, tx, op.OperationID, op.Action, "failed"); err != nil {
				_ = tx.Rollback(context.Background())
				return swept, err
			}
		}
		if err = tx.Commit(ctx); err != nil {
			return swept, err
		}
		if tag.RowsAffected() == 1 {
			swept++
			op.Status = "failed"
			op.Phase = phase
			op.UpdatedAt = time.Now().UTC()
			s.notifyOperationUpdate(op)
		}
	}
}

// RunSweeper runs SweepExpired every 5 seconds regardless of active SSE clients.
func (s *Service) RunSweeper(ctx context.Context, logger *slog.Logger) {
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	retention := time.NewTicker(time.Hour)
	defer retention.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-retention.C:
			step, cancel := context.WithTimeout(ctx, 2*time.Second)
			count, err := s.pruneUpdateLog(step)
			cancel()
			if err != nil && ctx.Err() == nil && logger != nil {
				logger.Warn("update_log_prune_failed")
			} else if count > 0 && logger != nil {
				logger.Info("update_log_pruned", "count", count)
			}
		case <-ticker.C:
			step, cancel := context.WithTimeout(ctx, 5*time.Second)
			count, err := s.SweepExpired(step)
			cancel()
			if err != nil && ctx.Err() == nil && logger != nil {
				logger.Warn("operation_deadline_sweep_failed", "error", err.Error())
			} else if count > 0 && logger != nil {
				logger.Info("operation_deadline_swept", "count", count)
			}
		}
	}
}

func postponeDispatch(ctx context.Context, tx pgx.Tx, id string, pending error) (bool, error) {
	if _, err := tx.Exec(ctx, `UPDATE station.app_operations SET updated_at=now() WHERE operation_id=$1`, id); err != nil {
		return true, err
	}
	if err := tx.Commit(ctx); err != nil {
		return true, err
	}
	return true, pending
}

// Older Runtime releases durably recorded this Helm-specific code. Preserve
// terminal replay and its diagnostic while translating to the lifecycle contract.
func normalizeRuntimeProgress(p *pb.AppProgress) *pb.AppProgress {
	if p != nil && p.Status == "failed" && p.ErrorCode == "CHART_EXECUTION_FAILED" {
		p.ErrorCode = "SERVICE_UNAVAILABLE"
	}
	return p
}

func validProgress(p *pb.AppProgress) bool {
	if p.DownloadedBytes < 0 || p.TotalBytes != nil && (*p.TotalBytes < 0 || p.DownloadedBytes > *p.TotalBytes) {
		return false
	}
	phases := map[string]bool{"checking": true, "downloading": true, "verifying": true, "installing": true, "starting": true, "warming": true, "stopping": true, "deleting": true, "completed": true}
	if !phases[p.Phase] {
		return false
	}
	switch p.Status {
	case "succeeded":
		return p.Phase == "completed" && p.ErrorCode == "" && p.ErrorMessage == ""
	case "failed":
		return p.Phase != "completed" && p.ErrorMessage != "" && (p.ErrorCode == "INVALID_ARGUMENT" || p.ErrorCode == "NOT_FOUND" || p.ErrorCode == "CONFLICT" || p.ErrorCode == "SERVICE_UNAVAILABLE" || p.ErrorCode == "INTERNAL" || p.ErrorCode == "PERMISSION_DENIED" || p.ErrorCode == "OPERATION_TIMEOUT")
	case "running":
		return p.Phase != "completed" && p.ErrorCode == "" && p.ErrorMessage == ""
	}
	return false
}
func (s *Service) Run(ctx context.Context, client pb.AppRuntimeClient, logger *slog.Logger) {
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			step, cancel := context.WithTimeout(ctx, 10*time.Second)
			_, err := s.DispatchOne(step, client)
			cancel()
			if err != nil && ctx.Err() == nil {
				logger.Warn("runtime_reconciliation_pending", "grpc_code", status.Code(err).String())
			}
		}
	}
}
