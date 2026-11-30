package identity

import (
	"context"
	"time"
)

// MappingSummary deliberately omits raw external subject, organization and
// directory references. A management list is not an identity assertion.
type MappingSummary struct {
	MappingID      string    `json:"mapping_id"`
	LocalMemberRef string    `json:"local_member_ref"`
	MemberLabel    string    `json:"member_label"`
	ProviderRef    string    `json:"provider_ref"`
	Active         bool      `json:"active"`
	Revision       int64     `json:"revision"`
	MappingEpoch   int64     `json:"mapping_epoch"`
	CreatedAt      time.Time `json:"created_at"`
	UpdatedAt      time.Time `json:"updated_at"`
}

type MappingPage struct {
	Items      []MappingSummary `json:"items"`
	NextCursor *string          `json:"next_cursor"`
}

// ListMappings always rechecks the real administrator session within the read
// transaction, before reading any identity data. A cursor only constrains the
// sort key; it never selects another organization or Station.
func (s *BusinessService) ListMappings(ctx context.Context, adminToken, after string, limit int) (MappingPage, error) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	out := MappingPage{Items: []MappingSummary{}}
	if limit < 1 || limit > 100 || (after != "" && !validUUIDv7(after)) {
		return out, Invalid
	}
	tx, err := s.identity.Pool.Begin(ctx)
	if err != nil {
		return out, err
	}
	defer tx.Rollback(context.Background())
	actor, err := s.lockManager(ctx, tx, adminToken)
	if err != nil {
		return out, err
	}
	var cursor any
	if after != "" {
		cursor = after
	}
	rows, err := tx.Query(ctx, `SELECT mapping_id::text,local_user_id::text,provider_ref,
 active,revision,mapping_epoch,created_at,COALESCE(revoked_at,created_at)
 FROM station.external_identity_mappings
 WHERE station_id=$1 AND local_organization_id=$2 AND ($3::uuid IS NULL OR mapping_id>$3)
 ORDER BY mapping_id LIMIT $4`, s.identity.StationID, actor.OrganizationID, cursor, limit+1)
	if err != nil {
		return out, err
	}
	for rows.Next() {
		var item MappingSummary
		if err = rows.Scan(&item.MappingID, &item.LocalMemberRef, &item.ProviderRef, &item.Active,
			&item.Revision, &item.MappingEpoch, &item.CreatedAt, &item.UpdatedAt); err != nil {
			rows.Close()
			return MappingPage{}, err
		}
		// Do not turn an external display name, email or auto-created username
		// into a verified person label. The internal member reference disambiguates.
		item.MemberLabel = "Business member"
		out.Items = append(out.Items, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return MappingPage{}, err
	}
	if len(out.Items) > limit {
		out.Items = out.Items[:limit]
		cursor := out.Items[limit-1].MappingID
		out.NextCursor = &cursor
	}
	if err = tx.Commit(ctx); err != nil {
		return MappingPage{}, err
	}
	return out, nil
}
