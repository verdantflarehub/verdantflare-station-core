package desktopoauth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"regexp"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var ErrRevocationConflict = errors.New("desktop revocation operation conflicts")

var serviceKeyID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

type ConnectionRevocationRequest struct {
	OperationID  string `json:"operation_id"`
	StationID    string `json:"station_id"`
	ConnectionID string `json:"connection_id"`
	Epoch        int64  `json:"authorization_epoch"`
}
type ConnectionRevocationReceipt struct {
	OperationID string `json:"operation_id"`
	State       string `json:"state"`
	Epoch       int64  `json:"authorization_epoch"`
}
type RevocationService struct {
	pool    *pgxpool.Pool
	station string
}

func NewRevocationService(pool *pgxpool.Pool, station string) (*RevocationService, error) {
	if pool == nil || !connectionIDValid(station) {
		return nil, invalid()
	}
	return &RevocationService{pool, station}, nil
}
func (s *RevocationService) StationID() string { return s.station }

// LockCredentialConnection is shared by revocation and future issuance. The
// ledger contains only a revocation floor, never an editable connection copy.
// Callers must still verify current member, mapping, provider and Studio facts.
func LockCredentialConnection(ctx context.Context, tx pgx.Tx, station, connection string) (int64, error) {
	if !connectionIDValid(station) || !connectionIDValid(connection) {
		return 0, invalid()
	}
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,28))", station+":"+connection); err != nil {
		return 0, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO station.desktop_credential_epochs(station_id,connection_id)
 VALUES($1,$2) ON CONFLICT DO NOTHING`, station, connection); err != nil {
		return 0, err
	}
	var floor int64
	err := tx.QueryRow(ctx, `SELECT revoked_through_epoch FROM station.desktop_credential_epochs
 WHERE station_id=$1 AND connection_id=$2 FOR UPDATE`, station, connection).Scan(&floor)
	return floor, err
}

// RevokeConnection is an internal service consumer, not a public or browser
// method. Only the authenticated Studio peer may attest a committed deletion.
// Replaying an old operation acknowledges its original epoch, not the current
// floor, so Studio can recover an ambiguous commit using the exact receipt.
func (s *RevocationService) RevokeConnection(ctx context.Context, keyID string, in ConnectionRevocationRequest) (ConnectionRevocationReceipt, error) {
	var out ConnectionRevocationReceipt
	if !serviceKeyID.MatchString(keyID) || !connectionIDValid(in.OperationID) || in.StationID != s.station || !connectionIDValid(in.ConnectionID) || in.Epoch < 1 {
		return out, invalid()
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	raw, err := json.Marshal(in)
	if err != nil {
		return out, err
	}
	digest := sha256.Sum256(raw)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return out, ErrConnectionUnavailable
	}
	defer tx.Rollback(context.Background())
	// An operation is globally immutable, including across different connections.
	if _, err = tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1,29))", in.OperationID); err != nil {
		return out, ErrConnectionUnavailable
	}
	var oldHash []byte
	err = tx.QueryRow(ctx, "SELECT request_hash FROM station.desktop_credential_revocations WHERE operation_id=$1", in.OperationID).Scan(&oldHash)
	if err == nil {
		if string(oldHash) != string(digest[:]) {
			return out, ErrRevocationConflict
		}
		if tx.Commit(ctx) != nil {
			return out, ErrConnectionUnavailable
		}
		return ConnectionRevocationReceipt{in.OperationID, "revoked", in.Epoch}, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return out, ErrConnectionUnavailable
	}
	if _, err = LockCredentialConnection(ctx, tx, s.station, in.ConnectionID); err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE station.desktop_credential_epochs SET revoked_through_epoch=GREATEST(revoked_through_epoch,$3)
 WHERE station_id=$1 AND connection_id=$2`, s.station, in.ConnectionID, in.Epoch); err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `UPDATE station.desktop_credentials SET state='revoked',revoked_at=clock_timestamp()
 WHERE station_id=$1 AND connection_id=$2 AND authorization_epoch<=$3 AND state<>'revoked'`, s.station, in.ConnectionID, in.Epoch); err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO station.desktop_credential_revocations(operation_id,station_id,connection_id,authorization_epoch,request_hash)
 VALUES($1,$2,$3,$4,$5)`, in.OperationID, s.station, in.ConnectionID, in.Epoch, digest[:]); err != nil {
		return out, ErrConnectionUnavailable
	}
	if _, err = tx.Exec(ctx, `INSERT INTO station.desktop_credential_audit(operation_id,service_key_id,action)
 VALUES($1,$2,'revoke_connection')`, in.OperationID, keyID); err != nil {
		return out, ErrConnectionUnavailable
	}
	if tx.Commit(ctx) != nil {
		return out, ErrConnectionUnavailable
	}
	return ConnectionRevocationReceipt{in.OperationID, "revoked", in.Epoch}, nil
}
