package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"math"
	"sort"
	"time"
)

type grantBucket struct {
	key                 string
	capacity, perSecond float64
}

// One committed transaction consumes the complete set, or none. Failed grant
// attempts do not roll the allowance back with their later domain transaction.
// The caller is a trusted Studio service supplying an ingress HMAC, never an IP.
func (s *GrantService) rate(ctx context.Context, source string, buckets ...grantBucket) error {
	if !sourceKeyValid(source) {
		return invalid()
	}
	buckets = append(buckets, grantBucket{"source:" + source, 10, 2})
	for i := range buckets {
		digest := sha256.Sum256([]byte("desktop-oauth:grants:v1:" + buckets[i].key))
		buckets[i].key = hex.EncodeToString(digest[:])
	}
	sort.Slice(buckets, func(i, j int) bool { return buckets[i].key < buckets[j].key })
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	var now time.Time
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ErrConnectionUnavailable
	}
	for _, b := range buckets {
		key, _ := hex.DecodeString(b.key)
		if _, err = tx.Exec(ctx, `INSERT INTO station.desktop_oauth_rate_buckets(station_id,bucket_key,available,updated_at)
 VALUES($1,$2,$3,$4) ON CONFLICT DO NOTHING`, s.station, key, b.capacity, now); err != nil {
			return ErrConnectionUnavailable
		}
	}
	// Read the clock after any row-lock waits, then update every bucket together.
	if err = tx.QueryRow(ctx, `SELECT clock_timestamp()`).Scan(&now); err != nil {
		return ErrConnectionUnavailable
	}
	for _, b := range buckets {
		key, _ := hex.DecodeString(b.key)
		var available float64
		var updated time.Time
		if err = tx.QueryRow(ctx, `SELECT available,updated_at FROM station.desktop_oauth_rate_buckets WHERE station_id=$1 AND bucket_key=$2 FOR UPDATE`, s.station, key).Scan(&available, &updated); err != nil {
			return ErrConnectionUnavailable
		}
		checked := now
		if checked.Before(updated) {
			checked = updated
		}
		available = math.Min(b.capacity, available+checked.Sub(updated).Seconds()*b.perSecond)
		if available < 1 {
			return ErrRateLimited
		}
		if _, err = tx.Exec(ctx, `UPDATE station.desktop_oauth_rate_buckets SET available=$3,updated_at=$4 WHERE station_id=$1 AND bucket_key=$2`, s.station, key, available-1, checked); err != nil {
			return ErrConnectionUnavailable
		}
	}
	if tx.Commit(ctx) != nil {
		return ErrConnectionUnavailable
	}
	return nil
}

func (s *GrantService) rateBrowser(ctx context.Context, source, session, connection string) error {
	digest := sha256.Sum256([]byte(session))
	buckets := []grantBucket{{"browser:" + hex.EncodeToString(digest[:]), 10, 0.5}}
	if connectionIDValid(connection) {
		buckets = append(buckets, grantBucket{"connection:" + connection, 10, 0.5})
	}
	return s.rate(ctx, source, buckets...)
}
func (s *GrantService) rateClient(ctx context.Context, source, client string) error {
	return s.rate(ctx, source, grantBucket{"client:" + client, 10, 0.5})
}
