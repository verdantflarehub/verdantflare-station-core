package operations

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/jackc/pgx/v5"
	"github.com/verdantflarehub/verdantflare-station-core/internal/appcenter"
	"github.com/verdantflarehub/verdantflare-station-core/internal/catalog"
)

var ErrAppCenterDependencyUnsatisfied = errors.New("DEPENDENCY_UNSATISFIED")

var studioExecutionDigestPattern = regexp.MustCompile(`^sha256:[a-f0-9]{64}$`)

type semverTuple struct {
	major, minor, patch int
}

func parseSemverTuple(raw string) (semverTuple, bool) {
	clean := strings.TrimSpace(strings.TrimPrefix(raw, "v"))
	if idx := strings.IndexAny(clean, "-+"); idx >= 0 {
		clean = clean[:idx]
	}
	parts := strings.Split(clean, ".")
	if len(parts) < 1 || len(parts) > 3 {
		return semverTuple{}, false
	}
	var vals [3]int
	for i := 0; i < len(parts); i++ {
		n, err := strconv.Atoi(parts[i])
		if err != nil || n < 0 {
			return semverTuple{}, false
		}
		vals[i] = n
	}
	return semverTuple{vals[0], vals[1], vals[2]}, true
}

func compareSemverTuple(a, b semverTuple) int {
	if a.major != b.major {
		if a.major > b.major {
			return 1
		}
		return -1
	}
	if a.minor != b.minor {
		if a.minor > b.minor {
			return 1
		}
		return -1
	}
	if a.patch != b.patch {
		if a.patch > b.patch {
			return 1
		}
		return -1
	}
	return 0
}

// SatisfiesVersionRange evaluates standard SemVer comparators (>=, >, <=, <, =, ^, ~, *).
func SatisfiesVersionRange(installedVersion, versionRange string) bool {
	installed, ok := parseSemverTuple(installedVersion)
	if !ok {
		return false
	}
	expr := strings.TrimSpace(versionRange)
	if expr == "" || expr == "*" {
		return true
	}
	// Support comma- or whitespace-separated conjunctions (e.g. ">=0.1.0, <2.0.0").
	normalized := strings.ReplaceAll(expr, ",", " ")
	tokens := strings.Fields(normalized)
	if len(tokens) == 0 {
		return true
	}
	for _, tok := range tokens {
		if !matchSemverClause(installed, tok) {
			return false
		}
	}
	return true
}

func matchSemverClause(installed semverTuple, clause string) bool {
	clause = strings.TrimSpace(clause)
	if clause == "" || clause == "*" {
		return true
	}
	switch {
	case strings.HasPrefix(clause, ">="):
		target, ok := parseSemverTuple(clause[2:])
		return ok && compareSemverTuple(installed, target) >= 0
	case strings.HasPrefix(clause, "<="):
		target, ok := parseSemverTuple(clause[2:])
		return ok && compareSemverTuple(installed, target) <= 0
	case strings.HasPrefix(clause, ">"):
		target, ok := parseSemverTuple(clause[1:])
		return ok && compareSemverTuple(installed, target) > 0
	case strings.HasPrefix(clause, "<"):
		target, ok := parseSemverTuple(clause[1:])
		return ok && compareSemverTuple(installed, target) < 0
	case strings.HasPrefix(clause, "^"):
		target, ok := parseSemverTuple(clause[1:])
		if !ok || compareSemverTuple(installed, target) < 0 {
			return false
		}
		var upper semverTuple
		switch {
		case target.major > 0:
			upper = semverTuple{target.major + 1, 0, 0}
		case target.minor > 0:
			upper = semverTuple{0, target.minor + 1, 0}
		default:
			upper = semverTuple{0, 0, target.patch + 1}
		}
		return compareSemverTuple(installed, upper) < 0
	case strings.HasPrefix(clause, "~"):
		target, ok := parseSemverTuple(clause[1:])
		if !ok || compareSemverTuple(installed, target) < 0 {
			return false
		}
		upper := semverTuple{target.major, target.minor + 1, 0}
		return compareSemverTuple(installed, upper) < 0
	case strings.HasPrefix(clause, "="):
		target, ok := parseSemverTuple(clause[1:])
		return ok && compareSemverTuple(installed, target) == 0
	default:
		target, ok := parseSemverTuple(clause)
		return ok && compareSemverTuple(installed, target) == 0
	}
}

func checkDependenciesAgainstInstalled(deps []catalog.MarketDependency, installed map[string]string) bool {
	for _, dep := range deps {
		if dep.AppID == "" {
			continue
		}
		ver, ok := installed[dep.AppID]
		if !ok || !SatisfiesVersionRange(ver, dep.VersionRange) {
			return false
		}
	}
	return true
}

func validateAppCenterDependencies(ctx context.Context, tx pgx.Tx, stationID, organizationID string, cat *catalog.Service, appID, appVersion string) error {
	if cat == nil {
		return nil
	}
	deps, err := cat.ResolveDependencies(ctx, appID, appVersion)
	if err != nil {
		return appcenter.ErrUnavailable
	}
	if len(deps) == 0 {
		return nil
	}
	installed := map[string]string{}
	rows, err := tx.Query(ctx, `SELECT app_id, app_version FROM station.app_installations WHERE station_id=$1 AND organization_id=$2 AND state='installed'`, stationID, organizationID)
	if err != nil {
		return err
	}
	for rows.Next() {
		var depAppID, depVer string
		if scanErr := rows.Scan(&depAppID, &depVer); scanErr != nil {
			rows.Close()
			return scanErr
		}
		installed[depAppID] = depVer
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if !checkDependenciesAgainstInstalled(deps, installed) {
		return ErrAppCenterDependencyUnsatisfied
	}
	return nil
}

// extractMarketPackageDigest returns the verified Market packageDigest from an
// execution JSON stored in station.appcenter_operation_inputs. Records without
// an explicit trusted source="market" marker fall back to static handling.
func extractMarketPackageDigest(appID, appVersion string, rawExecution []byte) (string, bool) {
	if len(rawExecution) == 0 {
		return "", false
	}
	var exec AppCenterExecution
	if err := json.Unmarshal(rawExecution, &exec); err != nil {
		return "", false
	}
	if exec.Source != "market" || exec.AppID != appID || exec.AppVersion != appVersion {
		return "", false
	}
	if exec.Action != "install" && exec.Action != "upgrade" {
		return "", false
	}
	digest := strings.ToLower(strings.TrimSpace(exec.TemplateDigest))
	if !studioExecutionDigestPattern.MatchString(digest) {
		return "", false
	}
	return digest, true
}

// EnrichFactsStudio resolves installed apps' Market studio blocks against their
// recorded Market package digests, updates each Fact's studioSource /
// studioReasonCode / studio fields, and recomputes facts.Revision.
func EnrichFactsStudio(ctx context.Context, cat *catalog.Service, facts *appcenter.Facts, marketPackageDigests map[string]string) {
	if facts == nil {
		return
	}
	// Only a single worker writes each card. Never publish a partial revision
	// or let a slow version prevent unrelated cached registrations from loading.
	jobs := make(chan int, len(facts.Items))
	for i := range facts.Items {
		item := &facts.Items[i]
		if item.Installation == nil || item.Installation.State != "installed" {
			continue
		}
		if marketPackageDigests[item.Installation.InstallationID] == "" {
			item.StudioSource = "static"
			item.StudioReasonCode = nil
			item.Studio = nil
			continue
		}
		jobs <- i
	}
	close(jobs)
	var workers sync.WaitGroup
	for range min(4, len(jobs)) {
		workers.Go(func() {
			for i := range jobs {
				item := &facts.Items[i]
				digest := marketPackageDigests[item.Installation.InstallationID]
				res := cat.ResolveStudioRegistration(ctx, item.AppID, item.Installation.AppVersion, digest)
				item.StudioSource = res.Source
				item.StudioReasonCode = appcenter.Text(res.ReasonCode)
				item.Studio = res.Studio
			}
		})
	}
	workers.Wait()
	facts.RecomputeRevision()
}
