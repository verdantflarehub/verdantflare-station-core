package operations

import (
	"context"
	"errors"
	"slices"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

// AppCenterViewV2 projects the v2 AppCenter list view strictly from DB facts
// and cached observations. It never blocks waiting for a live K8s/HTTP probe.
func (s *Service) AppCenterViewV2(ctx context.Context, user identity.IdentityContext, requestID string, syncHub *appstate.SyncHubV2) (appcenter.ViewV2, error) {
	var empty appcenter.ViewV2
	if s == nil || !s.canReadInstallations(user) {
		return empty, identity.Denied
	}
	if s.Pool == nil || s.Catalog == nil {
		return empty, appcenter.ErrUnavailable
	}
	tx, err := s.Pool.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.RepeatableRead, AccessMode: pgx.ReadOnly})
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}
	defer func() {
		cleanup, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = tx.Rollback(cleanup)
	}()

	instByApp := map[string]Installation{}
	rows, err := tx.Query(ctx, `SELECT `+installationColumns+` FROM station.app_installations WHERE station_id=$1 AND organization_id=$2 AND state<>'removed' ORDER BY installation_id LIMIT 1001`, s.StationID, user.OrganizationID)
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}
	for rows.Next() {
		inst, scanErr := scanInstallation(rows)
		if scanErr != nil {
			rows.Close()
			return empty, appcenter.ErrUnavailable
		}
		instByApp[inst.AppID] = inst
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}
	if len(instByApp) > 1000 {
		return empty, appcenter.ErrLimit
	}

	type opRow struct {
		OperationID     string
		AppID           string
		Action          string
		Status          string
		Phase           string
		DownloadedBytes int64
		TotalBytes      *int64
		ErrorCode       *string
		ErrorMessage    *string
		AcceptedAt      *time.Time
		DeadlineAt      *time.Time
		UpdatedAt       time.Time
	}
	activeByApp := map[string]opRow{}
	lastByApp := map[string]opRow{}
	opRows, err := tx.Query(ctx, `SELECT operation_id::text,app_id,action,status,phase,downloaded_bytes,total_bytes,error_code,error_message,accepted_at,deadline_at,updated_at
 FROM station.app_operations
 WHERE station_id=$1
   AND (
     status IN ('accepted','running')
     OR (organization_id=$2 AND operation_id IN (
       SELECT last_operation_id FROM station.app_installations WHERE station_id=$1 AND organization_id=$2 AND state<>'removed' AND last_operation_id IS NOT NULL
     ))
   )
 ORDER BY updated_at DESC, operation_id DESC LIMIT 1001`, s.StationID, user.OrganizationID)
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}
	for opRows.Next() {
		var r opRow
		if scanErr := opRows.Scan(&r.OperationID, &r.AppID, &r.Action, &r.Status, &r.Phase, &r.DownloadedBytes, &r.TotalBytes, &r.ErrorCode, &r.ErrorMessage, &r.AcceptedAt, &r.DeadlineAt, &r.UpdatedAt); scanErr != nil {
			opRows.Close()
			return empty, appcenter.ErrUnavailable
		}
		if r.Status == "accepted" || r.Status == "running" {
			if _, exists := activeByApp[r.AppID]; !exists {
				activeByApp[r.AppID] = r
			}
		} else {
			if _, exists := lastByApp[r.AppID]; !exists {
				lastByApp[r.AppID] = r
			}
		}
	}
	err = opRows.Err()
	opRows.Close()
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}

	states := s.AppStates
	if states == nil {
		states = &appstate.Service{StationID: s.StationID}
	}
	catalogItems, views, err := states.CatalogSnapshot(ctx, tx, user.OrganizationID, s.Catalog.Entries())
	if err != nil {
		return empty, appcenter.ErrUnavailable
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, appcenter.ErrUnavailable
	}

	var syncedAtStr *string
	stale := true
	probeFails := map[string]int{}
	if syncHub != nil {
		syncedAt, isStale, fails := syncHub.SnapshotMeta()
		stale = isStale
		probeFails = fails
		if syncedAt != nil {
			ts := syncedAt.UTC().Format(time.RFC3339)
			syncedAtStr = &ts
		}
	}

	canManage := slices.Contains(user.Roles, "admin") && slices.Contains(user.Scopes, "app:manage")
	groupSet := map[string]appcenter.GroupV2{}
	items := make([]appcenter.CardV2, 0, len(catalogItems))

	for _, entry := range catalogItems {
		gid := entry.GroupID
		if gid == "" {
			gid = "apps"
		}
		if _, ok := groupSet[gid]; !ok {
			groupSet[gid] = appcenter.GroupV2{ID: gid, Label: gid, Order: len(groupSet) + 1}
		}
		inst, installed := instByApp[entry.AppID]
		in := appcenter.CardV2Input{
			CardKey: entry.AppID,
			AppID:   entry.AppID,
			Display: appcenter.DisplayV2{
				Name:         entry.DisplayName,
				Description:  entry.DisplayName,
				GroupID:      gid,
				PublisherID:  entry.Brand,
				ResourceTags: []string{},
			},
			Installed:             installed,
			CandidateVersion:      entry.Version,
			CanManage:             canManage,
			IsModelApp:            gid == "model",
			StopGateEnabled:       isOperatorApp(entry.AppID),
			SupportsPurgeData:     isOperatorApp(entry.AppID),
			ConsecutiveProbeFails: probeFails[entry.AppID],
			ProbeHealthy:          true,
		}
		if in.Display.PublisherID == "" {
			in.Display.PublisherID = "verdantflare"
		}
		if installed {
			in.InstallationState = inst.State
			in.InstalledVersion = inst.AppVersion
			in.DesiredState = inst.DesiredState
		}
		if sv, ok := views[entry.AppID]; ok {
			switch sv.Runtime.State {
			case "conflict":
				in.BindingConflict = true
			case "degraded", "absent", "failed":
				in.ProbeHealthy = false
				if in.ConsecutiveProbeFails == 0 {
					in.ConsecutiveProbeFails = 2
				}
			}
		}
		if act, ok := activeByApp[entry.AppID]; ok {
			stepIdx, step := appcenter.MapPhaseToStep(act.Phase)
			startedAt := act.UpdatedAt
			if act.AcceptedAt != nil {
				startedAt = *act.AcceptedAt
			}
			deadlineAt := startedAt.Add(operationDeadline(act.Action))
			if act.DeadlineAt != nil {
				deadlineAt = *act.DeadlineAt
			}
			in.HasActiveOperation = true
			in.ActiveOp = &appcenter.ProgressV2{
				OperationID:     act.OperationID,
				Verb:            appcenter.MapActionToVerb(act.Action),
				StepIndex:       stepIdx,
				Step:            step,
				DownloadedBytes: act.DownloadedBytes,
				TotalBytes:      act.TotalBytes,
				StartedAt:       startedAt.UTC().Format(time.RFC3339),
				DeadlineAt:      deadlineAt.UTC().Format(time.RFC3339),
			}
		}
		if last, ok := lastByApp[entry.AppID]; ok {
			ec, em := "", ""
			if last.ErrorCode != nil {
				ec = *last.ErrorCode
			}
			if last.ErrorMessage != nil {
				em = *last.ErrorMessage
			}
			in.LastOp = appcenter.ProjectLastOperationV2(last.OperationID, last.Action, last.Status, ec, em, last.UpdatedAt)
			if in.LastOp != nil && (in.LastOp.Result == "failed" || in.LastOp.Result == "timed_out") {
				switch in.LastOp.Action {
				case "stop":
					if in.LastOp.Result == "timed_out" || in.DesiredState == "stopped" {
						in.StopFailed = true
					}
				case "upgrade":
					in.UpgradeFailed = true
				case "start", "restart":
					if in.LastOp.Result == "timed_out" {
						in.StartTimedOut = true
					}
				}
			}
		}
		items = append(items, appcenter.ProjectCardV2(in))
	}

	sort.Slice(items, func(i, j int) bool { return items[i].CardKey < items[j].CardKey })
	groups := make([]appcenter.GroupV2, 0, len(groupSet))
	for _, g := range groupSet {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool { return groups[i].ID < groups[j].ID })
	for i := range groups {
		groups[i].Order = i + 1
	}

	return appcenter.ViewV2{
		SchemaVersion: appcenter.SchemaVersionV2,
		RequestID:     requestID,
		Scope:         appcenter.ActorScope(user),
		Revision:      appcenter.ComputeViewRevisionV2(items),
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
		SyncedAt:      syncedAtStr,
		Stale:         stale,
		Groups:        groups,
		Items:         items,
	}, nil
}

// SubmitAppCenterV2 processes a v2 lifecycle command following the fixed admission
// order: auth -> idempotency -> app mutex -> revision -> action/params -> persist.
func (s *Service) SubmitAppCenterV2(ctx context.Context, user identity.IdentityContext, req appcenter.CommandRequestV2, syncHub *appstate.SyncHubV2) (*appcenter.CommandAcceptedV2, *appcenter.CommandRejectedV2) {
	reject := func(httpStatus int, code, msg string, activeOpID *string) (*appcenter.CommandAcceptedV2, *appcenter.CommandRejectedV2) {
		return nil, &appcenter.CommandRejectedV2{
			SchemaVersion:     appcenter.SchemaVersionV2,
			Status:            "rejected",
			HTTPStatus:        httpStatus,
			Code:              code,
			Message:           msg,
			ActiveOperationID: activeOpID,
		}
	}
	if !slices.Contains(user.Roles, "admin") || !slices.Contains(user.Scopes, "app:read") || !slices.Contains(user.Scopes, "app:manage") {
		return reject(403, "PERMISSION_DENIED", "Administrator app:manage scope is required", nil)
	}
	if s == nil || s.Pool == nil {
		return reject(422, "ACTION_NOT_ALLOWED", "Operation service unavailable", nil)
	}

	// Map v2 action ("remove") to storage action ("delete").
	storageAction := req.Action
	if storageAction == "remove" {
		storageAction = "delete"
	}

	// Check idempotency replay before evaluating current card revision.
	if existing, err := s.GetByIdempotencyKey(ctx, user, req.IdempotencyKey); err == nil {
		var savedPurge bool
		if err := s.Pool.QueryRow(ctx, `SELECT purge_data FROM station.app_operations WHERE operation_id=$1`, existing.OperationID).Scan(&savedPurge); err != nil {
			return reject(422, "ACTION_NOT_ALLOWED", "Unable to read original operation options", nil)
		}
		requestedPurge := req.Options != nil && req.Options.PurgeData != nil && *req.Options.PurgeData
		if existing.AppID == req.CardKey && existing.Action == storageAction && savedPurge == requestedPurge {
			deadline := existing.UpdatedAt.Add(operationDeadline(existing.Action))
			if existing.DeadlineAt != nil {
				deadline = *existing.DeadlineAt
			}
			return &appcenter.CommandAcceptedV2{
				SchemaVersion: appcenter.SchemaVersionV2,
				Status:        "accepted",
				OperationID:   existing.OperationID,
				Replayed:      true,
				DeadlineAt:    deadline.UTC().Format(time.RFC3339),
			}, nil
		}
		return reject(409, "IDEMPOTENCY_CONFLICT", "Idempotency key already used for a different command", nil)
	}

	view, err := s.AppCenterViewV2(ctx, user, req.RequestID, syncHub)
	if err != nil {
		return reject(422, "ACTION_NOT_ALLOWED", "Unable to evaluate current card state", nil)
	}
	var targetCard *appcenter.CardV2
	for i := range view.Items {
		if view.Items[i].CardKey == req.CardKey {
			targetCard = &view.Items[i]
			break
		}
	}
	if targetCard == nil {
		return reject(400, "INVALID_ARGUMENT", "Unknown application cardKey", nil)
	}
	if targetCard.State == "processing" && targetCard.Progress != nil {
		opID := targetCard.Progress.OperationID
		return reject(409, "OPERATION_IN_PROGRESS", "An operation is already in progress for this application", &opID)
	}
	if targetCard.Revision != req.ExpectedRevision {
		return reject(409, "STALE_REVISION", "Card revision has changed; refresh and retry", nil)
	}
	actionAllowed := false
	for _, a := range targetCard.Actions {
		if a.Kind == req.Action && a.Enabled {
			actionAllowed = true
			break
		}
	}
	if !actionAllowed {
		return reject(422, "ACTION_NOT_ALLOWED", "Requested action is not allowed in current card state", nil)
	}

	appVersion := ""
	if req.TargetVersion != nil {
		appVersion = *req.TargetVersion
	} else if targetCard.InstalledVersion != nil {
		appVersion = *targetCard.InstalledVersion
	} else if targetCard.CandidateVersion != nil {
		appVersion = *targetCard.CandidateVersion
	}

	purge := req.Options != nil && req.Options.PurgeData != nil && *req.Options.PurgeData
	op, err := s.Submit(ctx, user, Command{
		PurgeData:      purge,
		RequestID:      req.RequestID,
		IdempotencyKey: req.IdempotencyKey,
		OrganizationID: user.OrganizationID,
		StationID:      s.StationID,
		AppID:          targetCard.AppID,
		AppVersion:     appVersion,
		Action:         storageAction,
	})
	if err != nil {
		var inProg *ErrOperationInProgress
		if errors.As(err, &inProg) {
			var activeID *string
			if inProg.ActiveOperationID != "" {
				id := inProg.ActiveOperationID
				activeID = &id
			}
			return reject(409, "OPERATION_IN_PROGRESS", "An operation is already in progress for this application", activeID)
		}
		if errors.Is(err, identity.Conflict) {
			return reject(409, "IDEMPOTENCY_CONFLICT", "Command conflicts with an existing operation or idempotency key", nil)
		}
		if errors.Is(err, identity.Denied) {
			return reject(403, "PERMISSION_DENIED", "Permission denied", nil)
		}
		return reject(400, "INVALID_ARGUMENT", "Invalid command parameters", nil)
	}

	deadline := op.UpdatedAt.Add(operationDeadline(op.Action))
	if op.DeadlineAt != nil {
		deadline = *op.DeadlineAt
	}
	return &appcenter.CommandAcceptedV2{
		SchemaVersion: appcenter.SchemaVersionV2,
		Status:        "accepted",
		OperationID:   op.OperationID,
		Replayed:      false,
		DeadlineAt:    deadline.UTC().Format(time.RFC3339),
	}, nil
}
