package operations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appstate"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

var ErrIdleRequired = errors.New("idle condition not met")

type opRowV2 struct {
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

// AppCenterViewV2 projects the v2 AppCenter list view strictly from DB facts
// and cached observations. It never blocks waiting for a live K8s/HTTP probe.
func (s *Service) AppCenterViewV2(ctx context.Context, user identity.IdentityContext, requestID string, syncHub *appstate.SyncHubV2) (appcenter.ViewV2, error) {
	var empty appcenter.ViewV2
	if s == nil || !s.canViewAppCenter(user) {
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

	activeByApp := map[string]opRowV2{}
	lastByApp := map[string]opRowV2{}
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
		var r opRowV2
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

	var forceBases map[string]forceBasis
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

	return s.projectAppCenterViewV2(user, requestID, syncHub, catalogItems, views, instByApp, activeByApp, lastByApp, forceBases), nil
}

func (s *Service) projectAppCenterViewV2(
	user identity.IdentityContext,
	requestID string,
	syncHub *appstate.SyncHubV2,
	catalogItems []catalog.SnapshotItem,
	views map[string]appstate.MemoryView,
	instByApp map[string]Installation,
	activeByApp map[string]opRowV2,
	lastByApp map[string]opRowV2,
	forceBases map[string]forceBasis,
) appcenter.ViewV2 {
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
	nonCanonicalGroupSeq := 0
	type rankedCardV2 struct {
		card      appcenter.CardV2
		sortOrder int
	}
	rankedItems := make([]rankedCardV2, 0, len(catalogItems)+len(instByApp))
	seenApps := map[string]bool{}

	projectAppCard := func(appID, gid, displayName, description, brand, iconRef, candidateVersion string, sortOrder *int, registered, unboundOccupant bool) {
		if appID == "" || seenApps[appID] {
			return
		}
		seenApps[appID] = true
		gid = strings.TrimSpace(gid)
		if gid == "" || !appcenter.ValidIdentifierV2(gid) {
			gid = inferAppGroupIDV2(appID)
		}
		if _, ok := groupSet[gid]; !ok {
			if std, isStd := appcenter.CanonicalGroupV2(gid); isStd {
				groupSet[gid] = std
			} else {
				groupSet[gid] = appcenter.NonCanonicalGroupV2(gid, nonCanonicalGroupSeq)
				nonCanonicalGroupSeq++
			}
		}
		name := strings.TrimSpace(displayName)
		if name == "" {
			name = appID
		}
		name = truncateRunesV2(name, 256)
		desc := strings.TrimSpace(description)
		if desc == "" {
			desc = name
		}
		desc = truncateRunesV2(desc, 2000)
		rawBrand := strings.TrimSpace(brand)
		pub := rawBrand
		if pub == "" || !appcenter.ValidIdentifierV2(pub) {
			pub = "verdantflare"
		}
		resolvedIcon := appcenter.ResolveIconRefV2(iconRef, appID, rawBrand)
		cand := ""
		if registered {
			cand = strings.TrimSpace(candidateVersion)
		}
		inst, installed := instByApp[appID]
		in := appcenter.CardV2Input{
			CardKey: appID,
			AppID:   appID,
			Display: appcenter.DisplayV2{
				Name:         name,
				Description:  desc,
				GroupID:      gid,
				PublisherID:  pub,
				IconRef:      resolvedIcon,
				ResourceTags: []string{},
			},
			Installed:             installed,
			CandidateVersion:      cand,
			CanManage:             canManage,
			IsModelApp:            gid == "model",
			StopGateEnabled:       isOperatorApp(appID),
			SupportsPurgeData:     isOperatorApp(appID),
			ConsecutiveProbeFails: probeFails[appID],
			ProbeHealthy:          true,
		}
		if installed {
			in.InstallationState = inst.State
			in.InstalledVersion = inst.AppVersion
			in.DesiredState = inst.DesiredState
			sv, hasView := views[inst.InstallationID]
			if !hasView {
				sv, hasView = views[appID]
			}
			if hasView {
				if sv.Runtime.Quality == "conflict" || sv.Runtime.State == "conflict" || sv.Runtime.ReasonCode == "IDENTITY_CONFLICT" || appcenter.IsConflictReason(&sv.Runtime.ReasonCode) {
					in.BindingConflict = true
				} else {
					switch sv.Runtime.State {
					case "stopped":
						in.DesiredState = "stopped"
						in.WorkloadStopped = true
					case "degraded", "absent", "failed":
						in.ProbeHealthy = false
						if in.ConsecutiveProbeFails == 0 {
							in.ConsecutiveProbeFails = 2
						}
					}
				}
			}
		} else if unboundOccupant {
			in.BindingConflict = true
		}
		if act, ok := activeByApp[appID]; ok {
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
		if last, ok := lastByApp[appID]; ok {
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
					if (in.LastOp.Result == "timed_out" || in.DesiredState == "stopped") && !in.WorkloadStopped {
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
		ord := 1000
		if sortOrder != nil {
			ord = *sortOrder
		}
		rankedItems = append(rankedItems, rankedCardV2{card: appcenter.ProjectCardV2(in), sortOrder: ord})
	}

	for _, entry := range catalogItems {
		if !entry.Registered {
			continue
		}
		projectAppCard(entry.AppID, entry.GroupID, entry.DisplayName, entry.Description, entry.Brand, entry.IconRef, entry.Version, entry.SortOrder, true, false)
	}
	for _, entry := range catalogItems {
		if entry.Registered {
			continue
		}
		projectAppCard(entry.AppID, entry.GroupID, entry.DisplayName, entry.Description, entry.Brand, entry.IconRef, "", entry.SortOrder, false, entry.Deployment.UID != "")
	}
	for appID := range instByApp {
		projectAppCard(appID, "", appID, appID, "", "", "", nil, false, false)
	}

	groups := make([]appcenter.GroupV2, 0, len(groupSet))
	for _, g := range groupSet {
		groups = append(groups, g)
	}
	sort.Slice(groups, func(i, j int) bool {
		if groups[i].Order != groups[j].Order {
			return groups[i].Order < groups[j].Order
		}
		return groups[i].ID < groups[j].ID
	})

	groupOrderOf := func(gid string) int {
		if g, ok := groupSet[gid]; ok {
			return g.Order
		}
		return 1000001
	}
	sort.SliceStable(rankedItems, func(i, j int) bool {
		a, b := rankedItems[i], rankedItems[j]
		ga, gb := groupOrderOf(a.card.Display.GroupID), groupOrderOf(b.card.Display.GroupID)
		if ga != gb {
			return ga < gb
		}
		if a.card.Display.GroupID != b.card.Display.GroupID {
			return a.card.Display.GroupID < b.card.Display.GroupID
		}
		if a.sortOrder != b.sortOrder {
			return a.sortOrder < b.sortOrder
		}
		if a.card.Display.Name != b.card.Display.Name {
			return a.card.Display.Name < b.card.Display.Name
		}
		return a.card.CardKey < b.card.CardKey
	})
	items := make([]appcenter.CardV2, len(rankedItems))
	for i := range rankedItems {
		items[i] = rankedItems[i].card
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
	}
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
	if !slices.Contains(user.Roles, "admin") || !slices.Contains(user.Scopes, "app:read") || !slices.Contains(user.Scopes, "app:manage") || (s != nil && user.StationID != s.StationID) {
		return reject(403, "PERMISSION_DENIED", "Administrator app:manage scope is required", nil)
	}
	if s == nil || s.Pool == nil || s.AppCenterAdmissionSource == nil {
		return reject(422, "ACTION_NOT_ALLOWED", "Protected operation admission unavailable", nil)
	}

	// Map v2 action ("remove") to storage action ("delete").
	storageAction := req.Action
	if storageAction == "remove" {
		storageAction = "delete"
	}
	requestedPurge := req.Options != nil && req.Options.PurgeData != nil && *req.Options.PurgeData
	requestedForce := req.Options != nil && req.Options.Force != nil && *req.Options.Force

	var update *upgradeRequest
	if req.Options != nil {
		opts := req.Options
		if opts.RequireIdle && opts.PreviewToken == "" {
			return reject(400, "INVALID_ARGUMENT", "Preview required", nil)
		}
		if opts.PreviewToken != "" {
			if storageAction != "upgrade" || opts.Force != nil || req.TargetVersion == nil {
				return reject(400, "INVALID_ARGUMENT", "Invalid upgrade options", nil)
			}
			update = &upgradeRequest{req.ExpectedRevision, opts.PreviewToken, opts.RequireIdle, opts.DatabaseAccess}
		}
	}
	// Check idempotency replay before evaluating current card revision.
	if existing, err := s.GetByIdempotencyKey(ctx, user, req.IdempotencyKey); err == nil {
		var savedPurge, savedForce bool
		if err := s.Pool.QueryRow(ctx, `SELECT purge_data, (force_basis_operation_id IS NOT NULL) FROM station.app_operations WHERE operation_id=$1`, existing.OperationID).Scan(&savedPurge, &savedForce); err != nil {
			return reject(422, "ACTION_NOT_ALLOWED", "Unable to read original operation options", nil)
		}
		versionMatch := req.TargetVersion == nil || existing.AppVersion == *req.TargetVersion
		if existing.AppID == req.CardKey && existing.Action == storageAction && savedPurge == requestedPurge && savedForce == requestedForce && versionMatch && sameUpgrade(ctx, s.Pool, existing.OperationID, update) {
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
	var matchedAction *appcenter.ActionV2
	for i := range targetCard.Actions {
		if targetCard.Actions[i].Kind == req.Action && targetCard.Actions[i].Enabled {
			matchedAction = &targetCard.Actions[i]
			break
		}
	}
	if matchedAction == nil {
		return reject(422, "ACTION_NOT_ALLOWED", "Requested action is not allowed in current card state", nil)
	}
	if update != nil && (view.Stale || targetCard.CandidateVersion == nil || *targetCard.CandidateVersion != *req.TargetVersion) {
		return reject(409, "STALE_REVISION", "Refresh the upgrade candidate", nil)
	}
	if requestedPurge && (storageAction != "delete" || !isOperatorApp(targetCard.AppID)) {
		return reject(422, "ACTION_NOT_ALLOWED", "Purge data is only supported when removing operator applications", nil)
	}
	if requestedForce && storageAction != "upgrade" {
		return reject(422, "ACTION_NOT_ALLOWED", "Force option is only supported for upgrade commands", nil)
	}

	appVersion := ""
	if storageAction == "install" || storageAction == "upgrade" {
		if req.TargetVersion == nil || !appCenterVersion.MatchString(*req.TargetVersion) {
			return reject(400, "INVALID_ARGUMENT", "Valid targetVersion is required for install and upgrade", nil)
		}
		appVersion = *req.TargetVersion
	} else if req.TargetVersion != nil {
		return reject(400, "INVALID_ARGUMENT", "targetVersion must be null for start, stop, restart, and remove", nil)
	} else if targetCard.InstalledVersion != nil {
		appVersion = *targetCard.InstalledVersion
	} else if storageAction == "delete" {
		err := s.Pool.QueryRow(ctx, `SELECT app_version FROM station.app_installations WHERE station_id=$1 AND organization_id=$2 AND app_id=$3 AND state<>'removed' ORDER BY revision DESC LIMIT 1`, s.StationID, user.OrganizationID, targetCard.AppID).Scan(&appVersion)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return reject(422, "ACTION_NOT_ALLOWED", "Unable to read installation version", nil)
		}
		if errors.Is(err, pgx.ErrNoRows) && appVersion == "" && targetCard.CandidateVersion != nil {
			appVersion = *targetCard.CandidateVersion
		}
	}

	op, replayed, err := s.submitProtectedV2(ctx, user, Command{
		upgrade:        update,
		databaseAccess: req.Options != nil && req.Options.DatabaseAccess,
		PurgeData:      requestedPurge,
		RequestID:      req.RequestID,
		IdempotencyKey: req.IdempotencyKey,
		OrganizationID: user.OrganizationID,
		StationID:      s.StationID,
		AppID:          targetCard.AppID,
		AppVersion:     appVersion,
		Action:         storageAction,
		adoptExisting:  storageAction == "install" && matchedAction.Variant == "adopt",
	}, requestedForce)
	if err != nil {
		var inProg *ErrOperationInProgress
		if errors.As(err, &inProg) {
			if inProg.ActiveOperationID != "" {
				id := inProg.ActiveOperationID
				return reject(409, "OPERATION_IN_PROGRESS", "An operation is already in progress for this application", &id)
			}
			return reject(409, "STALE_REVISION", "Card state changed concurrently; refresh and retry", nil)
		}
		if errors.Is(err, identity.Conflict) {
			return reject(409, "IDEMPOTENCY_CONFLICT", "Command conflicts with an existing operation or idempotency key", nil)
		}
		if errors.Is(err, identity.Denied) {
			return reject(403, "PERMISSION_DENIED", "Permission denied", nil)
		}
		if errors.Is(err, ErrIdleRequired) {
			return reject(409, "ACTION_NOT_ALLOWED", "UPGRADE_DEFERRED: idle condition not confirmed", nil)
		}
		if errors.Is(err, ErrForceBasisStale) || errors.Is(err, ErrAppCenterBinding) {
			return reject(409, "STALE_REVISION", "Application runtime or installation binding changed; refresh and retry", nil)
		}
		if errors.Is(err, ErrAppCenterDependencyUnsatisfied) {
			return reject(422, "ACTION_NOT_ALLOWED", "Required application dependency is not installed or out of version range", nil)
		}
		if errors.Is(err, ErrAppCenterRelease) || errors.Is(err, ErrAppCenterUnsupported) || errors.Is(err, ErrAppCenterDispatch) || errors.Is(err, appcenter.ErrUnavailable) {
			return reject(422, "ACTION_NOT_ALLOWED", "Trusted application release or protected runtime is unavailable", nil)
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
		Replayed:      replayed,
		DeadlineAt:    deadline.UTC().Format(time.RFC3339),
	}, nil
}

func inferAppGroupIDV2(appID string) string {
	lower := strings.ToLower(strings.TrimSpace(appID))
	switch {
	case strings.HasPrefix(lower, "image-"), lower == "tryon":
		return "image"
	case strings.HasPrefix(lower, "music-"), strings.HasPrefix(lower, "speech-"):
		return "music"
	case strings.HasPrefix(lower, "video-"):
		return "video"
	case slices.Contains([]string{"chatgpt", "grok", "google", "google-flow", "fal", "higgsfield", "midjourney", "apimart"}, lower):
		return "channel"
	case slices.Contains([]string{"blender", "comfyui", "photocraft", "viewer"}, lower), strings.HasPrefix(lower, "world-"):
		return "desktop"
	case slices.Contains([]string{"project", "world", "resources", "network"}, lower):
		return "system"
	default:
		return "apps"
	}
}

func truncateRunesV2(s string, maxRunes int) string {
	if utf8.RuneCountInString(s) <= maxRunes {
		return s
	}
	count := 0
	for idx := range s {
		if count == maxRunes {
			return s[:idx]
		}
		count++
	}
	return s
}

// buildAppCenterV2Binding constructs and strictly validates the durable
// AppCenterCommand saved in station.appcenter_operation_inputs.prepared so
// worker.go dispatches v2 operations identically to v1 protected operations.
func buildAppCenterV2Binding(cmd Command, installed *Installation, execution AppCenterExecution, forceBasisID *string) (AppCenterCommand, error) {
	preparedCmd := cmd
	// purge_data is stored on station.app_operations.purge_data and is not part
	// of the v1 command-core JSON Schema decoded by appCenterDispatchInput.
	preparedCmd.PurgeData = false
	preparedCmd.adoptExisting = false

	expected := AppCenterExpected{
		AppVersion:            cmd.AppVersion,
		ReleaseDigest:         &execution.ReleaseDigest,
		PolicyRevision:        execution.PolicyRevision,
		ForceBasisOperationID: forceBasisID,
	}
	if cmd.Action != "install" && installed != nil {
		id := installed.InstallationID
		rev := installed.Revision
		expected.InstallationID = &id
		expected.InstallationRevision = &rev
	}
	if execution.WorkloadUID != "" {
		uid := execution.WorkloadUID
		expected.WorkloadUID = &uid
	}
	out := AppCenterCommand{
		SchemaVersion: 1,
		Command:       preparedCmd,
		Expected:      expected,
	}
	raw, err := json.Marshal(out)
	if err != nil {
		return AppCenterCommand{}, identity.Invalid
	}
	if _, err := DecodeAppCenterCommand(bytes.NewReader(raw)); err != nil {
		return AppCenterCommand{}, err
	}
	if err := validateAppCenterExecution(out, execution); err != nil {
		return AppCenterCommand{}, err
	}
	return out, nil
}

// lookupPersistedInstalledHelm recovers verified OCI chart digests from
// station.appcenter_operation_inputs when an already-installed application has
// been disabled or delisted in Hub (so Catalog.ResolveHelm returns nil).
func lookupPersistedInstalledHelm(ctx context.Context, tx pgx.Tx, stationID, orgID string, inst *Installation, action string) *catalog.Helm {
	if inst == nil || inst.AppID == "" {
		return nil
	}
	query := `SELECT inp.execution
 FROM station.app_operations o
 JOIN station.appcenter_operation_inputs inp ON inp.operation_id = o.operation_id
 WHERE o.station_id=$1
   AND o.organization_id=$2
   AND o.app_id=$3
   AND (o.installation_id=$4 OR o.installation_id IS NULL)
   AND o.action IN ('install', 'upgrade')
   AND o.status='succeeded'
 ORDER BY (o.app_version=$5) DESC, o.updated_at DESC, o.operation_id DESC
 LIMIT 1`
	if inst.State != "installed" && action == "delete" {
		query = `SELECT inp.execution
 FROM station.app_operations o
 JOIN station.appcenter_operation_inputs inp ON inp.operation_id = o.operation_id
 WHERE o.station_id=$1
   AND o.organization_id=$2
   AND o.app_id=$3
   AND (o.installation_id=$4 OR o.installation_id IS NULL)
   AND o.action IN ('install', 'upgrade')
 ORDER BY (o.status='succeeded') DESC, (o.app_version=$5) DESC, o.updated_at DESC, o.operation_id DESC
 LIMIT 1`
	}
	var raw []byte
	if err := tx.QueryRow(ctx, query, stationID, orgID, inst.AppID, inst.InstallationID, inst.AppVersion).Scan(&raw); err != nil || len(raw) == 0 {
		return nil
	}
	var prev AppCenterExecution
	if err := json.Unmarshal(raw, &prev); err != nil {
		return nil
	}
	if prev.AppID != inst.AppID || !transitionDigest.MatchString(prev.ReleaseDigest) || !transitionDigest.MatchString(prev.TemplateDigest) {
		return nil
	}
	return &catalog.Helm{
		OCIRef:          "oci://registry.verdantflare.ai/charts/" + inst.AppID,
		ChartName:       inst.AppID,
		ManifestDigest:  prev.ReleaseDigest,
		PackageDigest:   prev.TemplateDigest,
		TargetNamespace: "verdantflare-app",
		ReleaseName:     inst.AppID,
	}
}

func (s *Service) submitProtectedV2(ctx context.Context, u identity.IdentityContext, c Command, requestedForce bool) (Operation, bool, error) {
	var o Operation
	if len(c.RequestID) == 0 || len(c.RequestID) > 128 || c.StationID != s.StationID || c.OrganizationID != u.OrganizationID || len(c.IdempotencyKey) < 8 || len(c.IdempotencyKey) > 128 {
		return o, false, identity.Invalid
	}
	if !slices.Contains([]string{"install", "upgrade", "start", "stop", "restart", "delete"}, c.Action) {
		return o, false, identity.Invalid
	}
	if c.PurgeData && (c.Action != "delete" || !isOperatorApp(c.AppID)) {
		return o, false, identity.Invalid
	}

	tx, err := s.Pool.Begin(ctx)
	if err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	defer tx.Rollback(ctx)

	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, "idempotency:"+u.UserID+":"+u.OrganizationID+":"+s.StationID+":"+c.IdempotencyKey); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,0))`, s.StationID+":"+c.AppID); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,21))`, s.StationID+":"+c.AppID); err != nil {
		return o, false, appcenter.ErrUnavailable
	}

	var existingID, existingAppID, existingVersion, existingAction string
	var savedPurge, savedForce bool
	err = tx.QueryRow(ctx, `SELECT operation_id::text,app_id,app_version,action,purge_data,(force_basis_operation_id IS NOT NULL) FROM station.app_operations WHERE user_id=$1 AND organization_id=$2 AND station_id=$3 AND idempotency_key=$4`,
		u.UserID, u.OrganizationID, s.StationID, c.IdempotencyKey).Scan(&existingID, &existingAppID, &existingVersion, &existingAction, &savedPurge, &savedForce)
	if err == nil {
		versionMatch := existingVersion == c.AppVersion || (c.AppVersion == "" && slices.Contains([]string{"start", "stop", "restart", "delete"}, c.Action))
		if existingAppID != c.AppID || existingAction != c.Action || savedPurge != c.PurgeData || savedForce != requestedForce || !versionMatch || !sameUpgrade(ctx, tx, existingID, c.upgrade) {
			return o, false, identity.Conflict
		}
		o, err = read(ctx, tx, u, s.StationID, existingID)
		if err != nil {
			return o, false, err
		}
		return o, true, tx.Commit(ctx)
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return o, false, appcenter.ErrUnavailable
	}

	var activeID string
	err = tx.QueryRow(ctx, `SELECT operation_id::text FROM (
 SELECT operation_id, updated_at FROM station.app_operations WHERE station_id=$1 AND app_id=$2 AND status IN ('accepted','running')
 UNION ALL
 SELECT operation_id, updated_at FROM station.app_installation_transitions WHERE station_id=$1 AND app_id=$2 AND status NOT IN ('succeeded','failed')
 ) active ORDER BY updated_at DESC LIMIT 1`, s.StationID, c.AppID).Scan(&activeID)
	if err == nil {
		return o, false, &ErrOperationInProgress{ActiveOperationID: activeID}
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return o, false, appcenter.ErrUnavailable
	}

	var installed *Installation
	instRow, instErr := scanInstallation(tx.QueryRow(ctx, `SELECT `+installationColumns+` FROM station.app_installations WHERE station_id=$1 AND app_id=$2 AND state<>'removed' FOR UPDATE`, s.StationID, c.AppID))
	if instErr == nil {
		if instRow.OrganizationID != u.OrganizationID {
			return o, false, identity.Denied
		}
		installed = &instRow
	} else if !errors.Is(instErr, pgx.ErrNoRows) {
		return o, false, appcenter.ErrUnavailable
	}

	var fallbackHelm *catalog.Helm
	var forceBasisID *string
	allowIncompleteDelete := false

	switch c.Action {
	case "install":
		if installed != nil {
			if installed.State == "installed" {
				return o, false, ErrAppCenterBinding
			}
			// Retry on INSTALL_INCOMPLETE retires the failed/pending record inside
			// this atomic transaction; if admission rejects, rollback restores it.
			if _, err = tx.Exec(ctx, `UPDATE station.app_installations SET state='removed',revision=revision+1,updated_at=now() WHERE installation_id=$1`, installed.InstallationID); err != nil {
				return o, false, appcenter.ErrUnavailable
			}
			installed = nil
		}
	case "upgrade":
		if installed == nil || installed.State != "installed" || !appCenterUpgradeVersionAllowed(c.AppVersion, installed.AppVersion) {
			return o, false, ErrAppCenterBinding
		}
		if requestedForce {
			b, fbErr := scanForceBasis(tx.QueryRow(ctx, `SELECT `+forceBasisColumns+` FROM station.app_installations i JOIN station.app_operations o ON o.operation_id=i.last_operation_id WHERE i.installation_id=$1`, installed.InstallationID))
			if fbErr != nil || !b.usable(u.OrganizationID, s.StationID, c.AppID, installed.InstallationID) {
				return o, false, ErrForceBasisStale
			}
			basis := b.OperationID
			forceBasisID = &basis
		}
	case "start", "stop", "restart":
		if installed == nil || installed.State != "installed" {
			return o, false, ErrAppCenterBinding
		}
		c.AppVersion = installed.AppVersion
		fallbackHelm = lookupPersistedInstalledHelm(ctx, tx, s.StationID, u.OrganizationID, installed, c.Action)
	case "delete":
		if installed == nil || !slices.Contains([]string{"installed", "failed", "pending"}, installed.State) {
			return o, false, ErrAppCenterBinding
		}
		c.AppVersion = installed.AppVersion
		allowIncompleteDelete = true
		fallbackHelm = lookupPersistedInstalledHelm(ctx, tx, s.StationID, u.OrganizationID, installed, c.Action)
	}

	admResult, err := s.AppCenterAdmissionSource.readWithOptions(ctx, u, c, installed, fallbackHelm, allowIncompleteDelete)
	if err != nil {
		return o, false, err
	}
	execution := admResult.Execution
	if c.upgrade != nil {
		record, e := verifyPreview(u, c, installed, admResult, time.Now())
		if e != nil {
			return o, false, e
		}
		execution.Upgrade = record
	}

	if c.Action == "install" || c.Action == "upgrade" {
		if err = validateAppCenterDependencies(ctx, tx, s.StationID, u.OrganizationID, s.Catalog, c.AppID, c.AppVersion); err != nil {
			return o, false, err
		}
	}

	preparedCmd, err := buildAppCenterV2Binding(c, installed, execution, forceBasisID)
	if err != nil {
		return o, false, err
	}
	sum := appCenterHash(preparedCmd)

	installationID, err := reserveInstallation(ctx, tx, u, c, nil, execution.AdoptionInstallationID)
	if err != nil {
		return o, false, err
	}

	oid := uuid.Must(uuid.NewV7())
	now := time.Now().UTC()
	acceptedAt := now
	deadlineAt := now.Add(operationDeadline(c.Action))
	phase := "checking"
	if c.Action == "stop" || c.Action == "delete" {
		phase = "stopping"
	} else if c.Action == "restart" {
		phase = "starting"
	}

	if _, err = tx.Exec(ctx, `SAVEPOINT op_v2_insert`); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	_, err = tx.Exec(ctx, `INSERT INTO station.app_operations(operation_id,request_id,user_id,organization_id,station_id,app_id,app_version,action,status,phase,idempotency_key,request_hash,expected_workload_uid,force_basis_operation_id,accepted_at,deadline_at,purge_data) VALUES($1,$2,$3,$4,$5,$6,$7,$8,'accepted',$9,$10,$11,$12,$13,$14,$15,$16)`,
		oid, c.RequestID, u.UserID, u.OrganizationID, s.StationID, c.AppID, c.AppVersion, c.Action, phase, c.IdempotencyKey, sum[:], "", forceBasisID, acceptedAt, deadlineAt, c.PurgeData)
	if err != nil {
		if forceBasisConflict(err) {
			return o, false, ErrForceBasisStale
		}
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			if _, rbErr := tx.Exec(ctx, `ROLLBACK TO SAVEPOINT op_v2_insert`); rbErr != nil {
				return o, false, appcenter.ErrUnavailable
			}
			if pgErr.ConstraintName == "app_operations_one_active" {
				var existingActive string
				_ = tx.QueryRow(ctx, `SELECT operation_id::text FROM station.app_operations WHERE station_id=$1 AND app_id=$2 AND status IN ('accepted','running') LIMIT 1`, s.StationID, c.AppID).Scan(&existingActive)
				return o, false, &ErrOperationInProgress{ActiveOperationID: existingActive}
			}
			if strings.Contains(pgErr.ConstraintName, "idempotency") {
				var oldHash []byte
				if qErr := tx.QueryRow(ctx, `SELECT operation_id::text,request_hash,purge_data FROM station.app_operations WHERE user_id=$1 AND organization_id=$2 AND station_id=$3 AND idempotency_key=$4`, u.UserID, u.OrganizationID, s.StationID, c.IdempotencyKey).Scan(&existingID, &oldHash, &savedPurge); qErr == nil {
					if savedPurge != c.PurgeData || !bytes.Equal(oldHash, sum[:]) || !sameUpgrade(ctx, tx, existingID, c.upgrade) {
						return o, false, identity.Conflict
					}
					o, qErr = read(ctx, tx, u, s.StationID, existingID)
					if qErr != nil {
						return o, false, qErr
					}
					return o, true, tx.Commit(ctx)
				}
			}
		}
		return o, false, appcenter.ErrUnavailable
	}
	if _, err = tx.Exec(ctx, `RELEASE SAVEPOINT op_v2_insert`); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	if err = bindInstallationOperation(ctx, tx, installationID, oid.String(), c.Action); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	if (c.Action == "install" || c.Action == "upgrade") && s.databaseRequested(c.AppID, c.AppVersion) {
		if !c.databaseAccess {
			var granted bool
			if err = tx.QueryRow(ctx, hasGrantSQL, installationID).Scan(&granted); err != nil || !granted {
				return o, false, identity.Denied
			}
		} else if err = saveDatabaseGrant(ctx, tx, installationID, u.UserID); err != nil {
			return o, false, err
		}
	}
	if err = bindAppCenterInput(ctx, tx, oid.String(), preparedCmd, execution); err != nil {
		return o, false, appcenter.ErrUnavailable
	}
	if forceBasisID != nil {
		_, err = tx.Exec(ctx, `INSERT INTO station.audit_events(event_id,request_id,user_id,organization_id,session_id,action,outcome,details) VALUES($1,$2,$3,$4,$5,$6,'succeeded',$7)`,
			uuid.Must(uuid.NewV7()), c.RequestID, u.UserID, u.OrganizationID, u.SessionID, "app.upgrade.force.accepted", forceAuditDetails(preparedCmd, installationID, execution))
	} else {
		_, err = tx.Exec(ctx, `INSERT INTO station.audit_events(event_id,request_id,user_id,organization_id,session_id,action,outcome) VALUES($1,$2,$3,$4,$5,$6,'succeeded')`,
			uuid.Must(uuid.NewV7()), c.RequestID, u.UserID, u.OrganizationID, u.SessionID, "app."+c.Action+".accepted")
	}
	if err != nil {
		return o, false, appcenter.ErrUnavailable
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
	return o, false, tx.Commit(ctx)
}
