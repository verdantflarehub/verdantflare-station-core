// Package serviceidentity authenticates a single receiver's current registered
// service peer. It never resolves or grants a business user identity.
package serviceidentity

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"math"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var (
	ErrDenied      = errors.New("service identity denied")
	ErrUnavailable = errors.New("service identity unavailable")
	ErrInvalid     = errors.New("service registration invalid")
	ErrConflict    = errors.New("service registration conflicts")
	ErrRateLimited = errors.New("service rate limit exceeded")
)

const SecretPrefix = "vf-service-v1."

var keyIDPattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$`)

type Route struct {
	Method string
	Path   string
}

// Only these design-frozen routes can be registered. An operator cannot add a
// wildcard, public management route or an arbitrary service endpoint.
func allowedRoute(target string, r Route) bool {
	if r.Method != http.MethodPost {
		return false
	}
	if target == "studio" {
		return r.Path == "/internal/identity/desktop-connections/context/v1" || r.Path == "/internal/identity/mapping-invalidations/v1"
	}
	if target != "core" {
		return false
	}
	switch r.Path {
	case SiteOAuthRoot + "capabilities", SiteOAuthRoot + "register", SiteOAuthRoot + "requests", SiteOAuthRoot + "confirmation", SiteOAuthRoot + "decision",
		SiteOAuthRoot + "token", SiteOAuthRoot + "revoke", SiteOAuthRoot + "database-repair", SiteOAuthRoot + "introspect", SiteOAuthRoot + "grants", SiteOAuthRoot + "disconnect", SiteOAuthRoot + "used":
		return true
	case "/internal/identity/desktop-oauth/v1/register", "/internal/identity/desktop-oauth/v1/authorize",
		"/internal/identity/desktop-oauth/v1/decision", "/internal/identity/desktop-oauth/v1/token", "/internal/identity/desktop-oauth/v1/revoke",
		"/internal/identity/desktop-credentials/introspect/v1", "/internal/identity/desktop-credentials/revoke-connection/v1", "/internal/identity/desktop-credentials/locate/v1",
		"/internal/identity/business-browser/v1/begin", "/internal/identity/business-browser/v1/complete",
		"/internal/identity/business-browser/v1/resolve", "/internal/identity/business-browser/v1/revoke",
		"/internal/identity/business-browser/v1/native-context",
		"/internal/identity/business-browser/v1/cancel", "/internal/identity/business-browser/v1/recover",
		"/internal/identity/desktop-verifications/context/v1", "/internal/identity/content-credentials/resolve/v1":
		return true
	}
	return false
}

type Registry struct {
	pool                      *pgxpool.Pool
	station, caller, receiver string
	schema                    string
}

func (s *Registry) StationID() string { return s.station }
func (s *Registry) Receiver() string  { return s.receiver }

func New(pool *pgxpool.Pool, station, receiver string) (*Registry, error) {
	id, err := uuid.Parse(station)
	if pool == nil || err != nil || id.Version() != 7 || id.String() != station || (receiver != "core" && receiver != "studio") {
		return nil, ErrInvalid
	}
	caller, schema := "studio", "station"
	if receiver == "studio" {
		caller, schema = "core", "studio"
	}
	return &Registry{pool: pool, station: station, caller: caller, receiver: receiver, schema: schema}, nil
}

// DigestSecret validates a purpose-separated 256-bit secret and returns its
// digest. A prefix is not authorization; only a matching current registry is.
func DigestSecret(secret string) ([32]byte, error) {
	if !strings.HasPrefix(secret, SecretPrefix) {
		return [32]byte{}, ErrDenied
	}
	encoded := strings.TrimPrefix(secret, SecretPrefix)
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(decoded) != 32 || base64.RawURLEncoding.EncodeToString(decoded) != encoded {
		return [32]byte{}, ErrDenied
	}
	return sha256.Sum256([]byte(secret)), nil
}

type Enrollment struct {
	KeyID                string
	Digest               [32]byte
	NotBefore, ExpiresAt time.Time
	Routes               []Route
}

// Enroll is a controlled operator method, not an HTTP API or user action.
// The receiving Station, direction and maximum permissions are constructor
// facts. Existing IDs are never rebound, extended or implicitly reactivated.
func (s *Registry) Enroll(ctx context.Context, r Enrollment) error {
	if !keyIDPattern.MatchString(r.KeyID) || r.Digest == [32]byte{} || r.NotBefore.IsZero() ||
		!r.ExpiresAt.After(r.NotBefore) || r.ExpiresAt.Sub(r.NotBefore) > 30*24*time.Hour || len(r.Routes) == 0 {
		return ErrInvalid
	}
	seen := map[Route]bool{}
	for _, route := range r.Routes {
		if !allowedRoute(s.receiver, route) || seen[route] {
			return ErrInvalid
		}
		seen[route] = true
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,27))", s.station+":"+s.caller+":"+s.receiver); err != nil {
		return ErrUnavailable
	}
	rows, err := tx.Query(ctx, `SELECT key_id,not_before,expires_at FROM `+s.schema+`.identity_service_keys
 WHERE station_id=$1 AND caller_service=$2 AND target_service=$3 AND revoked_at IS NULL
 AND not_before<$5 AND expires_at>$4 FOR UPDATE`, s.station, s.caller, s.receiver, r.NotBefore, r.ExpiresAt)
	if err != nil {
		return ErrUnavailable
	}
	var overlaps int
	valid := true
	for rows.Next() {
		var id string
		var start, end time.Time
		if err = rows.Scan(&id, &start, &end); err != nil {
			rows.Close()
			return ErrUnavailable
		}
		if start.Before(r.NotBefore) {
			start = r.NotBefore
		}
		if end.After(r.ExpiresAt) {
			end = r.ExpiresAt
		}
		overlaps++
		valid = valid && id != r.KeyID && end.Sub(start) <= 10*time.Minute
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return ErrUnavailable
	}
	// A rotation may have one overlapping predecessor. Overlapping multiple
	// predecessors is conservatively refused, even when their intervals differ.
	if !valid || overlaps > 1 {
		return ErrConflict
	}
	tag, err := tx.Exec(ctx, `INSERT INTO `+s.schema+`.identity_service_keys
 (key_id,station_id,caller_service,target_service,token_hash,not_before,expires_at)
 VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT DO NOTHING`, r.KeyID, s.station, s.caller, s.receiver, r.Digest[:], r.NotBefore, r.ExpiresAt)
	if err != nil {
		return ErrUnavailable
	}
	if tag.RowsAffected() != 1 {
		return ErrConflict
	}
	for _, route := range r.Routes {
		if _, err = tx.Exec(ctx, `INSERT INTO `+s.schema+`.identity_service_routes(key_id,method,route) VALUES($1,$2,$3)`, r.KeyID, route.Method, route.Path); err != nil {
			return ErrUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}

// Revoke commits to the same receiver database all replicas consult. There is
// no cache or notification window before the next request must be refused.
func (s *Registry) Revoke(ctx context.Context, keyID string) error {
	if !keyIDPattern.MatchString(keyID) {
		return ErrInvalid
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	tag, err := s.pool.Exec(ctx, `UPDATE `+s.schema+`.identity_service_keys SET revoked_at=COALESCE(revoked_at,clock_timestamp())
 WHERE key_id=$1 AND station_id=$2 AND caller_service=$3 AND target_service=$4`, keyID, s.station, s.caller, s.receiver)
	if err != nil {
		return ErrUnavailable
	}
	if tag.RowsAffected() == 0 {
		return ErrDenied
	}
	return nil
}

// Peer cannot be constructed with an identity from an incoming request.
type Peer struct{ keyID, station, caller, receiver string }

func (p Peer) KeyID() string { return p.keyID }

// Authenticate does not read the body. Callers must not parse secrets or touch
// business state until this current TLS, identity and exact-route check passes.
func (s *Registry) Authenticate(ctx context.Context, r *http.Request) (Peer, error) {
	var out Peer
	if r.TLS == nil || r.TLS.Version < tls.VersionTLS12 || r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery ||
		len(r.Header.Values("Authorization")) != 1 || len(r.Header.Values("X-Service-Key-Id")) != 1 ||
		len(r.Header.Values("Cookie")) != 0 || !allowedRoute(s.receiver, Route{r.Method, r.URL.Path}) {
		return out, ErrDenied
	}
	for _, name := range []string{"X-User-Id", "X-Organization-Id", "X-Organization-Admin", "X-Project-Id"} {
		if len(r.Header.Values(name)) != 0 {
			return out, ErrDenied
		}
	}
	keyID := r.Header.Get("X-Service-Key-Id")
	if !keyIDPattern.MatchString(keyID) || !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		return out, ErrDenied
	}
	digest, err := DigestSecret(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if err != nil {
		return out, ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var expected []byte
	var activeCount int
	err = s.pool.QueryRow(ctx, `WITH clock AS (SELECT clock_timestamp() AS at)
 SELECT k.token_hash,(SELECT count(*) FROM `+s.schema+`.identity_service_keys a,clock
 WHERE a.station_id=k.station_id AND a.caller_service=k.caller_service AND a.target_service=k.target_service
 AND a.revoked_at IS NULL AND a.not_before<=clock.at AND a.expires_at>clock.at)
 FROM `+s.schema+`.identity_service_keys k,clock
 WHERE k.key_id=$1 AND k.station_id=$2 AND k.caller_service=$3 AND k.target_service=$4
 AND k.revoked_at IS NULL AND k.not_before<=clock.at AND k.expires_at>clock.at
 AND EXISTS(SELECT 1 FROM `+s.schema+`.identity_service_routes r WHERE r.key_id=k.key_id AND r.method=$5 AND r.route=$6)`,
		keyID, s.station, s.caller, s.receiver, r.Method, r.URL.Path).Scan(&expected, &activeCount)
	if errors.Is(err, pgx.ErrNoRows) {
		return out, ErrDenied
	}
	if err != nil {
		return out, ErrUnavailable
	}
	if len(expected) != 32 || activeCount > 2 || subtle.ConstantTimeCompare(expected, digest[:]) != 1 {
		return out, ErrDenied
	}
	return Peer{keyID, s.station, s.caller, s.receiver}, nil
}

// Limit uses shared receiver storage, not per-replica or per-key allowances.
// object is an already bounded connection ID or token digest from the handler.
// Both buckets commit together; a refusal has no partially consumed allowance.
func (s *Registry) Limit(ctx context.Context, p Peer, object string) error {
	if p.station != s.station || p.caller != s.caller || p.receiver != s.receiver || p.keyID == "" || len(object) > 4096 {
		return ErrDenied
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrUnavailable
	}
	defer tx.Rollback(context.Background())
	var now time.Time
	if tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now) != nil {
		return ErrUnavailable
	}
	type bucket struct {
		key          string
		burst, speed float64
	}
	buckets := []bucket{{"service:" + s.caller + ":" + s.receiver, 400, 200}}
	if object != "" {
		buckets = append(buckets, bucket{"object:" + s.caller + ":" + s.receiver + ":" + object, 100, 50})
	}
	for _, b := range buckets {
		hash := sha256.Sum256([]byte("vf-identity-rate:v1:" + b.key))
		if _, err = tx.Exec(ctx, `INSERT INTO `+s.schema+`.identity_service_rate_buckets(station_id,bucket_key,available,updated_at)
 VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.station, hash[:], b.burst, now); err != nil {
			return ErrUnavailable
		}
		var balance float64
		var updated time.Time
		if tx.QueryRow(ctx, `SELECT available,updated_at FROM `+s.schema+`.identity_service_rate_buckets
 WHERE station_id=$1 AND bucket_key=$2 FOR UPDATE`, s.station, hash[:]).Scan(&balance, &updated) != nil {
			return ErrUnavailable
		}
		at := now
		if at.Before(updated) {
			at = updated
		}
		balance = math.Min(b.burst, balance+at.Sub(updated).Seconds()*b.speed)
		if balance < 1 {
			return ErrRateLimited
		}
		if _, err = tx.Exec(ctx, `UPDATE `+s.schema+`.identity_service_rate_buckets SET available=$3,updated_at=$4
 WHERE station_id=$1 AND bucket_key=$2`, s.station, hash[:], balance-1, at); err != nil {
			return ErrUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return ErrUnavailable
	}
	return nil
}
