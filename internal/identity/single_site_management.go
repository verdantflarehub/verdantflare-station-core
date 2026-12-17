package identity

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

type SiteGrantSummary struct {
	ID           string     `json:"grant_id"`
	Client       string     `json:"display_name"`
	Resource     string     `json:"resource_kind"`
	AuthorizedAt time.Time  `json:"authorized_at"`
	LastCall     *time.Time `json:"last_successful_call_at,omitempty"`
	ExpiresAt    time.Time  `json:"expires_at"`
	Status       string     `json:"status"`
	Revision     int64      `json:"revision"`
}
type SiteGrantPage struct {
	Items []SiteGrantSummary `json:"items"`
	Next  string             `json:"next,omitempty"`
}

func (o *SiteOAuth) Grants(ctx context.Context, session, cursor string) (SiteGrantPage, error) {
	var empty SiteGrantPage
	if cursor != "" && !validUUIDv7(cursor) {
		return empty, Invalid
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(context.Background())
	actor, err := o.service.credentialActor(ctx, tx, session)
	if err != nil {
		return empty, err
	}
	rows, err := tx.Query(ctx, `SELECT g.grant_id::text,c.client_name,CASE WHEN right(g.resource,4)='/mcp' THEN 'standard' ELSE 'portable-v1' END,
 g.issued_at,g.last_used_at,g.valid_until,
 CASE WHEN g.valid_until<=clock_timestamp() THEN 'expired' WHEN g.last_used_at IS NULL THEN 'pending' ELSE 'used' END,g.revision
 FROM station.mcp_oauth_grants g JOIN station.mcp_oauth_clients c USING(client_id)
 WHERE g.user_id=$1 AND g.organization_id=$2 AND c.issuer=$3 AND g.issued_at IS NOT NULL AND g.revoked_at IS NULL
 AND (NULLIF($4,'') IS NULL OR g.grant_id<NULLIF($4,'')::uuid)
 ORDER BY g.grant_id DESC LIMIT 21`, actor.UserID, actor.OrganizationID, o.issuer, cursor)
	if err != nil {
		return empty, err
	}
	defer rows.Close()
	page := SiteGrantPage{Items: []SiteGrantSummary{}}
	for rows.Next() {
		if len(page.Items) == 20 {
			page.Next = page.Items[19].ID
			break
		}
		var s SiteGrantSummary
		if err = rows.Scan(&s.ID, &s.Client, &s.Resource, &s.AuthorizedAt, &s.LastCall, &s.ExpiresAt, &s.Status, &s.Revision); err != nil {
			return empty, err
		}
		page.Items = append(page.Items, s)
	}
	return page, rows.Err()
}

type SiteGrantReceipt struct {
	ID        string `json:"grant_id"`
	Revision  int64  `json:"revision"`
	Operation string `json:"operation_id"`
}

func (o *SiteOAuth) Disconnect(ctx context.Context, session, id, operation string, revision int64) (SiteGrantReceipt, error) {
	var empty SiteGrantReceipt
	if !validUUIDv7(id) || !validUUIDv7(operation) || revision < 1 {
		return empty, Invalid
	}
	tx, err := o.service.Pool.Begin(ctx)
	if err != nil {
		return empty, err
	}
	defer tx.Rollback(context.Background())
	actor, err := o.service.credentialActor(ctx, tx, session)
	if err != nil {
		return empty, err
	}
	if err = ownerLock(ctx, tx, actor); err != nil {
		return empty, err
	}
	var prev string
	var current int64
	var revoked bool
	err = tx.QueryRow(ctx, `SELECT coalesce(g.revoke_operation::text,''),g.revision,g.revoked_at IS NOT NULL FROM station.mcp_oauth_grants g JOIN station.mcp_oauth_clients c USING(client_id)
 WHERE g.grant_id=$1 AND g.user_id=$2 AND g.organization_id=$3 AND c.issuer=$4 AND g.issued_at IS NOT NULL FOR UPDATE OF g`, id, actor.UserID, actor.OrganizationID, o.issuer).Scan(&prev, &current, &revoked)
	if errors.Is(err, pgx.ErrNoRows) {
		return empty, Denied
	}
	if err != nil {
		return empty, err
	}
	if prev == operation && current == revision+1 {
		return SiteGrantReceipt{id, current, operation}, nil
	}
	if revoked || current != revision {
		return empty, Conflict
	}
	var used bool
	err = tx.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM station.mcp_oauth_grants WHERE user_id=$1 AND organization_id=$2 AND revoke_operation=$3)`, actor.UserID, actor.OrganizationID, operation).Scan(&used)
	if err != nil {
		return empty, err
	}
	if used {
		return empty, Conflict
	}
	_, err = tx.Exec(ctx, `UPDATE station.mcp_oauth_grants SET revoked_at=clock_timestamp(),revision=revision+1,revoke_operation=$2 WHERE grant_id=$1`, id, operation)
	if err != nil {
		return empty, err
	}
	if err = audit(ctx, tx, operation, "identity.mcp_oauth.disconnect", "succeeded", &actor.UserID, &actor.OrganizationID, &actor.SessionID); err != nil {
		return empty, err
	}
	if err = tx.Commit(ctx); err != nil {
		return empty, err
	}
	return SiteGrantReceipt{id, current + 1, operation}, nil
}

// Called only by trusted Studio dispatch after a successful tool result.
func (o *SiteOAuth) RecordCall(ctx context.Context, id, resource string) error {
	if !validUUIDv7(id) || !o.resources[resource] {
		return Invalid
	}
	_, err := o.service.Pool.Exec(ctx, `UPDATE station.mcp_oauth_grants SET last_used_at=clock_timestamp() WHERE grant_id=$1 AND resource=$2 AND revoked_at IS NULL AND issued_at IS NOT NULL`, id, resource)
	return err
}
