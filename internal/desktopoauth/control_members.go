package desktopoauth

import (
	"context"
	"errors"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

// ControlMemberDirectory is the member-lookup consumer. Its controlled route
// is supplied only after the provider's actual endpoint has been aligned.
type ControlMemberDirectory struct {
	provider *ControlHandoffProvider
	route    string
}

var _ identity.BusinessDirectory = (*ControlMemberDirectory)(nil)
var memberLookupRoute = regexp.MustCompile(`^/internal/agent-handoff/[a-zA-Z0-9/_-]+$`)

func NewControlMemberDirectory(provider *ControlHandoffProvider, route string) (*ControlMemberDirectory, error) {
	if provider == nil || len(route) > 256 || !memberLookupRoute.MatchString(route) ||
		path.Clean(route) != route || strings.HasSuffix(route, "/") {
		return nil, invalid()
	}
	return &ControlMemberDirectory{provider, route}, nil
}

type controlMemberRequest struct {
	ProtocolVersion         int    `json:"protocol_version"`
	ProviderRef             string `json:"provider_ref"`
	RecipientClientRef      string `json:"recipient_client_ref"`
	StationID               string `json:"station_id"`
	LocalOrganizationRef    string `json:"target_local_organization_ref"`
	ExternalOrganizationRef string `json:"external_organization_ref"`
	SubjectRef              string `json:"subject_ref"`
	IdentityRevision        string `json:"expected_identity_revision"`
}

type controlMemberResponse struct {
	ProtocolVersion         int       `json:"protocol_version"`
	ProviderRef             string    `json:"provider_ref"`
	RecipientClientRef      string    `json:"recipient_client_ref"`
	StationID               string    `json:"station_id"`
	LocalOrganizationRef    string    `json:"target_local_organization_ref"`
	SubjectRef              string    `json:"subject_ref"`
	CenterUserRef           string    `json:"center_user_ref"`
	ExternalOrganizationRef string    `json:"external_organization_ref"`
	IdentityRevision        string    `json:"identity_revision"`
	Active                  bool      `json:"active"`
	CheckedAt               time.Time `json:"checked_at"`
}

func (d *ControlMemberDirectory) LookupMember(ctx context.Context, q identity.DirectoryQuery) (identity.DirectoryMember, error) {
	denied := identity.DirectoryMember{DirectoryQuery: q}
	if d == nil || d.provider == nil || ctx == nil {
		return denied, ErrConnectionUnavailable
	}
	c := d.provider.config
	if q.StationID != c.StationID || c.Organizations[q.LocalOrganizationID] == "" ||
		c.Organizations[q.LocalOrganizationID] != q.ExternalOrganizationRef ||
		!opaqueValue(q.SubjectRef, 256) || !opaqueValue(q.Revision, 256) {
		return denied, nil
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	in := controlMemberRequest{1, controlHandoffProviderRef, c.RecipientClientRef, c.StationID,
		q.LocalOrganizationID, q.ExternalOrganizationRef, q.SubjectRef, q.Revision}
	var out controlMemberResponse
	started := time.Now().UTC()
	err := d.provider.call(ctx, d.route, in, &out, false)
	if errors.Is(err, ErrGrantDenied) {
		return denied, nil
	}
	if err != nil {
		return denied, err
	}
	now := time.Now().UTC()
	if ctx.Err() != nil || out.ProtocolVersion != 1 || out.ProviderRef != controlHandoffProviderRef ||
		out.RecipientClientRef != c.RecipientClientRef || out.StationID != q.StationID ||
		out.LocalOrganizationRef != q.LocalOrganizationID || out.SubjectRef != q.SubjectRef ||
		out.ExternalOrganizationRef != q.ExternalOrganizationRef || out.IdentityRevision != q.Revision ||
		!opaqueValue(out.CenterUserRef, 256) || !out.Active || out.CheckedAt.IsZero() ||
		out.CheckedAt.Before(started.Add(-2*time.Second)) || out.CheckedAt.After(now.Add(2*time.Second)) {
		return denied, ErrConnectionUnavailable
	}
	return identity.DirectoryMember{DirectoryQuery: q, Active: true}, nil
}
