package desktopoauth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrRateLimited = errors.New("desktop OAuth rate limit exceeded")

// RegistrationService only persists anonymous public-client metadata. It has
// no credential issuer or identity-management dependency. Mounting its HTTP
// consumer still requires the registered Studio service identity boundary.
type RegistrationService struct {
	pool      *pgxpool.Pool
	stationID string
}

func (s *RegistrationService) StationID() string { return s.stationID }

func NewRegistrationService(pool *pgxpool.Pool, stationID string) (*RegistrationService, error) {
	id, err := uuid.Parse(stationID)
	if pool == nil || err != nil || id.Version() != 7 || id.String() != stationID {
		return nil, invalid()
	}
	return &RegistrationService{pool: pool, stationID: stationID}, nil
}

type RegisteredClient struct {
	ClientMetadata
	ClientID       string `json:"client_id"`
	ClientIssuedAt int64  `json:"client_id_issued_at"`
}

func sourceKeyValid(key string) bool {
	if len(key) != 64 {
		return false
	}
	b, err := hex.DecodeString(key)
	return err == nil && hex.EncodeToString(b) == key
}

// consumeRegistrationSource is one shared token bucket: ten attempts/minute,
// burst five. Failed protocol attempts consume a complete source allowance;
// a rate/quota refusal never partially commits an operation's allowances.
func (s *RegistrationService) consumeRegistrationSource(ctx context.Context, tx pgx.Tx, key string, now time.Time) error {
	digest := sha256.Sum256([]byte("desktop-oauth:register:source:v1:" + key))
	if _, err := tx.Exec(ctx, `INSERT INTO station.desktop_oauth_rate_buckets(station_id,bucket_key,available,updated_at)
 VALUES($1,$2,5,$3) ON CONFLICT DO NOTHING`, s.stationID, digest[:], now); err != nil {
		return err
	}
	var available float64
	var updated time.Time
	if err := tx.QueryRow(ctx, `SELECT available,updated_at FROM station.desktop_oauth_rate_buckets
 WHERE station_id=$1 AND bucket_key=$2 FOR UPDATE`, s.stationID, digest[:]).Scan(&available, &updated); err != nil {
		return err
	}
	// All replicas use the database clock. A backward clock movement neither
	// creates allowance nor moves updated_at backward to manufacture a refill.
	if now.Before(updated) {
		now = updated
	}
	available = math.Min(5, available+now.Sub(updated).Seconds()/6)
	if available < 1 {
		return ErrRateLimited
	}
	_, err := tx.Exec(ctx, `UPDATE station.desktop_oauth_rate_buckets SET available=$3,updated_at=$4
 WHERE station_id=$1 AND bucket_key=$2`, s.stationID, digest[:], available-1, now)
	return err
}

// Register accepts a rate key only from an authenticated Studio proxy. The key
// is that proxy's HMAC of its verified ingress source, not a client field or IP.
// No registered metadata can supply a user, Station, resource or connection.
func (s *RegistrationService) Register(ctx context.Context, sourceRateKey string, raw []byte) (RegisteredClient, error) {
	var out RegisteredClient
	if !sourceKeyValid(sourceRateKey) {
		return out, invalid()
	}
	metadata, parseErr := Registration(raw)
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	// Serialize the Station quota before reading counts, including concurrent
	// requests using different source keys or Core replicas.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,26))", s.stationID); err != nil {
		return out, err
	}
	var now time.Time
	if err = tx.QueryRow(ctx, "SELECT clock_timestamp()").Scan(&now); err != nil {
		return out, err
	}
	if parseErr == nil {
		var hourly, active int
		err = tx.QueryRow(ctx, `SELECT count(*) FILTER (WHERE registered_at>$2::timestamptz-interval '1 hour'),
 count(*) FILTER (WHERE expires_at>$2) FROM station.desktop_oauth_clients WHERE station_id=$1`, s.stationID, now).Scan(&hourly, &active)
		if err != nil {
			return out, err
		}
		if hourly >= 1000 || active >= 1000 {
			return out, ErrRateLimited
		}
	}
	if err = s.consumeRegistrationSource(ctx, tx, sourceRateKey, now); err != nil {
		return out, err
	}
	if parseErr != nil {
		if err = tx.Commit(ctx); err != nil {
			return out, err
		}
		return out, parseErr
	}
	random := make([]byte, 32)
	if _, err = rand.Read(random); err != nil {
		return out, err
	}
	out.ClientID = base64.RawURLEncoding.EncodeToString(random)
	out.ClientIssuedAt = now.Unix()
	metadata.Scope = Scope
	out.ClientMetadata = metadata
	_, err = tx.Exec(ctx, `INSERT INTO station.desktop_oauth_clients
 (client_id,station_id,client_name,redirect_uri,registered_at,expires_at)
 VALUES($1,$2,$3,$4,$5,$6)`, out.ClientID, s.stationID, metadata.Name, metadata.RedirectURIs[0], now, now.Add(24*time.Hour))
	if err != nil {
		return RegisteredClient{}, err
	}
	if err = tx.Commit(ctx); err != nil {
		return RegisteredClient{}, err
	}
	return out, nil
}
