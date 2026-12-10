package identity

import (
	"context"
	"errors"
	"slices"

	"github.com/jackc/pgx/v5"
)

// Station-wide identity row-lock order (CX02):
//
//  1. station.users rows, several users sorted by user_id;
//  2. station.sessions rows (several sessions sorted by session_id);
//  3. organization / membership / activation rows of the locked users;
//  4. station.self_mcp_credentials rows (se -> c for the same credential).
//
// Owner advisory locks (hashtextextended(user:org, 20261202)) are taken after
// the caller's own user and session locks and before target se/c locks.
// No path may hold a session row while waiting for a user row: the token owner
// is located read-only first (never used for authorization), then the user row
// is locked, and only then is the session re-read and locked.

// tokenOwner locates the user that owns a token hash without taking locks.
// The result only selects which user row to lock; authorization always re-reads
// the session after that lock is held.
func tokenOwner(ctx context.Context, tx pgx.Tx, hash []byte) (string, error) {
	var owner string
	err := tx.QueryRow(ctx, `SELECT user_id::text FROM station.sessions WHERE token_hash=$1`, hash).Scan(&owner)
	if errors.Is(err, pgx.ErrNoRows) {
		return "", Unauthenticated
	}
	return owner, err
}

// lockUsers locks each listed user row in ascending user_id order. A true value
// requests FOR UPDATE, false requests FOR SHARE. Missing rows are ignored; the
// caller's subsequent joined read decides authorization.
func lockUsers(ctx context.Context, tx pgx.Tx, modes map[string]bool) error {
	for _, id := range userLockOrder(modes) {
		mode := " FOR SHARE"
		if modes[id] {
			mode = " FOR UPDATE"
		}
		if _, err := tx.Exec(ctx, `SELECT 1 FROM station.users WHERE user_id=$1`+mode, id); err != nil {
			return err
		}
	}
	return nil
}

// userLockOrder returns the deterministic user lock order. Canonical lowercase
// UUID text sorts identically to PostgreSQL's bytewise uuid ordering.
func userLockOrder(modes map[string]bool) []string {
	ids := make([]string, 0, len(modes))
	for id := range modes {
		if id != "" {
			ids = append(ids, id)
		}
	}
	slices.Sort(ids)
	return ids
}

// lockTokenUsers resolves the token owner read-only and locks it together with
// any additional users. owner selects FOR UPDATE for the owner row; extra users
// are always locked FOR UPDATE because they are mutation targets.
func lockTokenUsers(ctx context.Context, tx pgx.Tx, hash []byte, ownerExclusive bool, extra ...string) (string, error) {
	owner, err := tokenOwner(ctx, tx, hash)
	if err != nil {
		return "", err
	}
	modes := map[string]bool{owner: ownerExclusive}
	for _, id := range extra {
		modes[id] = true
	}
	return owner, lockUsers(ctx, tx, modes)
}
