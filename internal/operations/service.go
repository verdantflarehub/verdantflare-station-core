package operations

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/releasebinding"
	pb "github.com/verdantflarehub/verdantflare-station-core/internal/runtimev1"
	"log/slog"
	"slices"
	"strings"
	"time"
)

// ErrOperationInProgress indicates that an active operation or transition
// already exists for the target app. It matches identity.Conflict for v1 callers.
type ErrOperationInProgress struct {
	ActiveOperationID string
}

func (e *ErrOperationInProgress) Error() string {
	return "operation already in progress"
}

func (e *ErrOperationInProgress) Is(target error) bool {
	return target == identity.Conflict
}

type Command struct {
	upgrade             *upgradeRequest
	databaseAccess      bool
	PurgeData           bool   `json:"purge_data,omitempty"`
	ExpectedWorkloadUID string `json:"expected_workload_uid,omitempty"`
	RequestID           string `json:"request_id"`
	IdempotencyKey      string `json:"idempotency_key"`
	OrganizationID      string `json:"organization_id"`
	StationID           string `json:"station_id"`
	AppID               string `json:"app_id"`
	AppVersion          string `json:"app_version"`
	Action              string `json:"action"`
	adoptExisting       bool
}
type Operation struct {
	RequestID      string `json:"request_id"`
	OperationID    string `json:"operation_id"`
	OrganizationID string `json:"organization_id"`
	StationID      string `json:"station_id"`
	AppID          string `json:"app_id"`
	AppVersion     string `json:"app_version"`
	Action         string `json:"action"`
	Status         string `json:"status"`
	Phase          string `json:"phase"`
	Download       struct {
		DownloadedBytes int64    `json:"downloaded_bytes"`
		TotalBytes      *int64   `json:"total_bytes"`
		Percent         *float64 `json:"percent"`
	} `json:"download"`
	Error              any        `json:"error"`
	AcceptedAt         *time.Time `json:"accepted_at,omitempty"`
	DeadlineAt         *time.Time `json:"deadline_at,omitempty"`
	DownloadProgressAt *time.Time `json:"download_progress_at,omitempty"`
	UpdatedAt          time.Time  `json:"updated_at"`
}
type Service struct {
	OperatorDB                 OperatorDatabase
	ForwardRecoveryRuntime     TransitionRuntime
	transitionAdmissionEnabled bool
	Pool                       *pgxpool.Pool
	Catalog                    *catalog.Service
	AppStates                  *appstate.Service
	StationID                  string
	Releases                   *releasebinding.Source
	TransitionReleases         *TransitionReleases
	AppCenterRuntime           pb.AppCenterRuntimeClient
	AppCenterAdmissionSource   *AppCenterAdmissionSource
	SnapshotInstallationLookup func(ctx context.Context, orgID, stationID, appID string) (Installation, error)
	OnOperationProgress        func(op Operation)
	OnOperationTerminal        func(op Operation)
}

func (s *Service) Submit(ctx context.Context, u identity.IdentityContext, c Command) (Operation, error) {
	return s.submit(ctx, u, c, nil, nil, nil)
}
func (s *Service) submit(ctx context.Context, u identity.IdentityContext, c Command, preinstalled *PreinstalledCommand, constrained *AppCenterCommand, admission AppCenterAdmission) (Operation, error) {
	var o Operation
	if !slices.Contains(u.Roles, "admin") || !slices.Contains(u.Scopes, "app:manage") {
		return o, identity.Denied
	}
	if len(c.RequestID) == 0 || len(c.RequestID) > 128 {
		return o, identity.Invalid
	}
	if c.StationID != s.StationID || c.OrganizationID != u.OrganizationID || len(c.IdempotencyKey) < 8 || len(c.IdempotencyKey) > 128 {
		return o, identity.Invalid
	}
	if c.Action != "install" && c.Action != "upgrade" && c.Action != "start" && c.Action != "stop" && c.Action != "restart" && c.Action != "delete" && c.Action != "adopt" {
		return o, identity.Invalid
	}
	if c.Action == "adopt" {
		if _, e := uuid.Parse(c.ExpectedWorkloadUID); e != nil {
			return o, identity.Invalid
		}
	} else if c.ExpectedWorkloadUID != "" {
		return o, identity.Invalid
	}
	if c.PurgeData && (c.Action != "delete" || !isOperatorApp(c.AppID)) {
		return o, identity.Invalid
	}
	sum := commandHash(c, preinstalled)
	if constrained != nil {
		sum = appCenterHash(*constrained)
	}
	tx, e := s.Pool.Begin(ctx)
	if e != nil {
		return o, e
	}
	defer tx.Rollback(ctx)
	var old []byte
	var id, originalRequestID string
	var phase string
	_, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "idempotency:"+u.UserID+":"+u.OrganizationID+":"+s.StationID+":"+c.IdempotencyKey)
	if e != nil {
		return o, e
	}
	// Serialize submissions for an app so concurrent operations cannot both be accepted.
	_, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, s.StationID+":"+c.AppID)
	if e != nil {
		return o, e
	}
	var savedPurge bool
	e = tx.QueryRow(ctx, `SELECT operation_id::text,request_hash,request_id,purge_data FROM station.app_operations WHERE user_id=$1 AND organization_id=$2 AND station_id=$3 AND idempotency_key=$4`, u.UserID, u.OrganizationID, s.StationID, c.IdempotencyKey).Scan(&id, &old, &originalRequestID, &savedPurge)
	if e == nil {
		// Legacy digests included request_id; compare using the stored tracing ID.
		legacyCommand := c
		legacyCommand.RequestID = originalRequestID
		legacyRaw, _ := json.Marshal(legacyCommand)
		legacy := sha256.Sum256(legacyRaw)
		if savedPurge != c.PurgeData || (string(old) != string(sum[:]) && (preinstalled != nil || constrained != nil || string(old) != string(legacy[:]))) {
			return o, identity.Conflict
		}
		o, e = read(ctx, tx, u, s.StationID, id)
		if e != nil {
			return o, e
		}
		return o, tx.Commit(ctx)
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return o, e
	}
	var execution AppCenterExecution
	if constrained != nil {
		installed, err := validateAppCenterInstallation(ctx, tx, u, *constrained)
		if err != nil {
			if errors.Is(err, ErrAppCenterBinding) {
				slog.WarnContext(ctx, "appcenter binding rejected", "stage", "installation_record", "app", c.AppID, "request_id", c.RequestID)
			}
			return o, err
		}
		// Only an exact replay above can use the retired force protocol.
		if constrained.Expected.ForceBasisOperationID != nil {
			return o, ErrAppCenterUnsupported
		}
		if admission == nil {
			return o, ErrAppCenterRelease
		}
		admissionCommand := c
		admissionCommand.adoptExisting = c.Action == "install" && constrained.Expected.WorkloadUID != nil
		execution, err = admission(ctx, u, admissionCommand, installed)
		if err != nil {
			if errors.Is(err, ErrAppCenterBinding) {
				slog.WarnContext(ctx, "appcenter admission failed", "app", c.AppID, "request_id", c.RequestID)
			}
			return o, err
		}
		if err = validateAppCenterExecution(*constrained, execution); err != nil {
			if errors.Is(err, ErrAppCenterBinding) {
				slog.WarnContext(ctx, "appcenter binding rejected", "stage", "prepared_execution", "app", c.AppID, "request_id", c.RequestID)
			}
			return o, err
		}
		if c.Action == "install" || c.Action == "upgrade" {
			if err = validateAppCenterDependencies(ctx, tx, s.StationID, u.OrganizationID, s.Catalog, c.AppID, c.AppVersion); err != nil {
				return o, err
			}
		}
	} else {
		if s.Catalog == nil {
			return o, identity.Invalid
		}
		a, ok := s.Catalog.Entry(c.AppID)
		if !ok || a.Version != c.AppVersion {
			return o, identity.Invalid
		}
	}
	if preinstalled != nil {
		if e = s.validatePreinstalled(ctx, tx, u, preinstalled); e != nil {
			return o, e
		}
	}
	if _, e = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,21))`, s.StationID+":"+c.AppID); e != nil {
		return o, e
	}
	var activeID string
	e = tx.QueryRow(ctx, `SELECT operation_id::text FROM (
 SELECT operation_id, updated_at FROM station.app_operations WHERE station_id=$1 AND app_id=$2 AND status IN ('accepted','running')
 UNION ALL
 SELECT operation_id, updated_at FROM station.app_installation_transitions WHERE station_id=$1 AND app_id=$2 AND status NOT IN ('succeeded','failed')
 ) active ORDER BY updated_at DESC LIMIT 1`, s.StationID, c.AppID).Scan(&activeID)
	if e == nil {
		return o, &ErrOperationInProgress{ActiveOperationID: activeID}
	}
	if !errors.Is(e, pgx.ErrNoRows) {
		return o, e
	}
	installationID, e := reserveInstallation(ctx, tx, u, c, preinstalled, execution.AdoptionInstallationID)
	if e != nil {
		return o, e
	}
	oid := uuid.Must(uuid.NewV7())
	now := time.Now().UTC()
	acceptedAt := now
	deadlineAt := now.Add(operationDeadline(c.Action))
	phase = "checking"
	if c.Action == "stop" || c.Action == "delete" {
		phase = "stopping"
	}
	if c.Action == "restart" {
		phase = "starting"
	}
	var forceBasisID *string
	if constrained != nil {
		forceBasisID = constrained.Expected.ForceBasisOperationID
	}
	if _, e = tx.Exec(ctx, `SAVEPOINT op_insert`); e != nil {
		return o, e
	}
	_, e = tx.Exec(ctx, `INSERT INTO station.app_operations(operation_id,request_id,user_id,organization_id,station_id,app_id,app_version,action,status,phase,idempotency_key,request_hash,expected_workload_uid,force_basis_operation_id,accepted_at,deadline_at) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'accepted',$9,$10,$11,$12,$13,$14,$15)`, oid, c.RequestID, u.UserID, u.OrganizationID, s.StationID, c.AppID, c.AppVersion, c.Action, phase, c.IdempotencyKey, sum[:], c.ExpectedWorkloadUID, forceBasisID, acceptedAt, deadlineAt)
	if e != nil {
		if forceBasisConflict(e) {
			return o, ErrForceBasisStale
		}
		var pgErr *pgconn.PgError
		if errors.As(e, &pgErr) && pgErr.Code == "23505" {
			if _, rbErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT op_insert`); rbErr != nil {
				return o, e
			}
			if pgErr.ConstraintName == "app_operations_one_active" {
				var existingActive string
				_ = tx.QueryRow(ctx, `SELECT operation_id::text FROM station.app_operations WHERE station_id=$1 AND app_id=$2 AND status IN ('accepted','running') LIMIT 1`, s.StationID, c.AppID).Scan(&existingActive)
				return o, &ErrOperationInProgress{ActiveOperationID: existingActive}
			}
			if strings.Contains(pgErr.ConstraintName, "idempotency") {
				if qErr := tx.QueryRow(ctx, `SELECT operation_id::text,request_hash,request_id,purge_data FROM station.app_operations WHERE user_id=$1 AND organization_id=$2 AND station_id=$3 AND idempotency_key=$4`, u.UserID, u.OrganizationID, s.StationID, c.IdempotencyKey).Scan(&id, &old, &originalRequestID, &savedPurge); qErr == nil {
					if savedPurge != c.PurgeData || string(old) != string(sum[:]) {
						return o, identity.Conflict
					}
					o, qErr = read(ctx, tx, u, s.StationID, id)
					if qErr != nil {
						return o, qErr
					}
					return o, tx.Commit(ctx)
				}
			}
		}
		return o, e
	}
	if _, e = tx.Exec(ctx, `RELEASE SAVEPOINT op_insert`); e != nil {
		return o, e
	}
	if c.PurgeData {
		if _, e = tx.Exec(ctx, `UPDATE station.app_operations SET purge_data=true WHERE operation_id=$1`, oid); e != nil {
			return o, e
		}
	}
	if e = bindInstallationOperation(ctx, tx, installationID, oid.String(), c.Action); e != nil {
		return o, e
	}
	if constrained != nil {
		if e = bindAppCenterInput(ctx, tx, oid.String(), *constrained, execution); e != nil {
			return o, e
		}
	}
	if preinstalled != nil {
		if e = bindPreinstalled(ctx, tx, oid.String(), installationID, preinstalled.Release); e != nil {
			return o, e
		}
	}
	if forceBasisID != nil {
		_, e = tx.Exec(ctx, `INSERT INTO station.audit_events(event_id,request_id,user_id,organization_id,session_id,action,outcome,details) VALUES($1,$2,$3,$4,$5,$6,'succeeded',$7)`, uuid.Must(uuid.NewV7()), c.RequestID, u.UserID, u.OrganizationID, u.SessionID, "app.upgrade.force.accepted", forceAuditDetails(*constrained, installationID, execution))
	} else {
		_, e = tx.Exec(ctx, `INSERT INTO station.audit_events(event_id,request_id,user_id,organization_id,session_id,action,outcome) VALUES($1,$2,$3,$4,$5,$6,'succeeded')`, uuid.Must(uuid.NewV7()), c.RequestID, u.UserID, u.OrganizationID, u.SessionID, "app."+c.Action+".accepted")
	}
	if e != nil {
		return o, e
	}
	o = Operation{
		RequestID:      c.RequestID,
		OperationID:    oid.String(),
		OrganizationID: u.OrganizationID,
		StationID:      s.StationID,
		AppID:          c.AppID,
		AppVersion:     c.AppVersion,
		Action:         c.Action,
		Status:         "accepted",
		Phase:          phase,
		AcceptedAt:     &acceptedAt,
		DeadlineAt:     &deadlineAt,
		UpdatedAt:      now,
	}
	return o, tx.Commit(ctx)
}

// Get never reveals operations owned by another user or organization.
func (s *Service) Get(ctx context.Context, u identity.IdentityContext, id string) (Operation, error) {
	if !slices.Contains(u.Roles, "admin") || !slices.Contains(u.Scopes, "app:read") {
		return Operation{}, identity.Denied
	}
	if _, err := uuid.Parse(id); err != nil {
		return Operation{}, identity.Invalid
	}
	return read(ctx, s.Pool, u, s.StationID, id)
}

func (s *Service) GetByIdempotencyKey(ctx context.Context, u identity.IdentityContext, key string) (Operation, error) {
	if !slices.Contains(u.Roles, "admin") || !slices.Contains(u.Scopes, "app:read") {
		return Operation{}, identity.Denied
	}
	if len(key) < 8 || len(key) > 128 {
		return Operation{}, identity.Invalid
	}
	var id string
	err := s.Pool.QueryRow(ctx, `SELECT operation_id::text FROM station.app_operations WHERE user_id=$1 AND organization_id=$2 AND station_id=$3 AND idempotency_key=$4`, u.UserID, u.OrganizationID, s.StationID, key).Scan(&id)
	if err != nil {
		return Operation{}, err
	}
	return read(ctx, s.Pool, u, s.StationID, id)
}

type querier interface {
	QueryRow(context.Context, string, ...any) pgx.Row
}

func read(ctx context.Context, db querier, u identity.IdentityContext, stationID, id string) (Operation, error) {
	var o Operation
	var code, message *string
	err := db.QueryRow(ctx, `SELECT request_id,operation_id::text,organization_id::text,station_id::text,app_id,app_version,action,status,phase,downloaded_bytes,total_bytes,error_code,error_message,accepted_at,deadline_at,download_progress_at,updated_at FROM station.app_operations WHERE operation_id=$1 AND user_id=$2 AND organization_id=$3 AND station_id=$4`, id, u.UserID, u.OrganizationID, stationID).Scan(&o.RequestID, &o.OperationID, &o.OrganizationID, &o.StationID, &o.AppID, &o.AppVersion, &o.Action, &o.Status, &o.Phase, &o.Download.DownloadedBytes, &o.Download.TotalBytes, &code, &message, &o.AcceptedAt, &o.DeadlineAt, &o.DownloadProgressAt, &o.UpdatedAt)
	if err != nil {
		return o, err
	}
	if o.Download.TotalBytes != nil {
		percent := float64(0)
		if *o.Download.TotalBytes > 0 {
			percent = min(100, 100*float64(o.Download.DownloadedBytes)/float64(*o.Download.TotalBytes))
		}
		o.Download.Percent = &percent
	}
	if o.Status == "failed" {
		c, m := "INTERNAL", "Operation failed"
		if code != nil {
			c = *code
		}
		if message != nil {
			m = *message
		}
		o.Error = map[string]string{"code": c, "message": m, "request_id": o.RequestID}
	}
	return o, nil
}
