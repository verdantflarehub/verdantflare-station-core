package identity

import (
	"context"

	"github.com/google/uuid"
)

// OrgUsernames resolves user IDs to usernames, limited to active-or-former members of
// the organisation so a member can never learn names outside their organisation.
// Unknown or foreign IDs are simply absent from the result.
func (s *Service) OrgUsernames(ctx context.Context, org string, ids []string) (map[string]string, error) {
	out := map[string]string{}
	if s == nil || s.Pool == nil || len(ids) == 0 {
		return out, nil
	}
	if _, err := uuid.Parse(org); err != nil {
		return out, Invalid
	}
	valid := make([]string, 0, len(ids))
	for _, id := range ids {
		if u, err := uuid.Parse(id); err == nil && u.String() == id {
			valid = append(valid, id)
		}
	}
	if len(valid) == 0 {
		return out, nil
	}
	rows, err := s.Pool.Query(ctx, `SELECT u.user_id::text,u.username FROM station.users u JOIN station.memberships m USING(user_id) WHERE m.organization_id=$1 AND u.user_id=ANY($2::uuid[])`, org, valid)
	if err != nil {
		return out, err
	}
	defer rows.Close()
	for rows.Next() {
		var id, name string
		if err = rows.Scan(&id, &name); err != nil {
			return out, err
		}
		out[id] = name
	}
	return out, rows.Err()
}
