package desktopoauth

import (
	"context"
	"crypto/sha256"
	"time"
)

// NativeBrowserContext adds only immutable provider facts to a freshly resolved
// business browser. It does not create a connection or issue an MCP credential.
type NativeBrowserContext struct {
	GrantIdentity
	ProviderRef             string    `json:"provider_ref"`
	Issuer                  string    `json:"issuer"`
	RecipientClientRef      string    `json:"recipient_client_ref"`
	ExternalOrganizationRef string    `json:"external_organization_ref"`
	IdentityRevision        string    `json:"identity_revision"`
	CheckedAt               time.Time `json:"checked_at"`
	ValidUntil              time.Time `json:"valid_until"`
}

func (s *BrowserSessionService) NativeContext(ctx context.Context, secret string) (NativeBrowserContext, error) {
	var empty NativeBrowserContext
	started := time.Now()
	p, e := s.ResolveBrowser(ctx, secret)
	if e != nil {
		return empty, e
	}
	h := sha256.Sum256([]byte(secret))
	f, e := s.browserFact(ctx, s.pool, h[:], "", false)
	if e != nil {
		return empty, e
	}
	a, b := p, f.identity
	a.ExpiresAt, b.ExpiresAt = time.Time{}, time.Time{}
	if a != b || !f.active(time.Now()) || f.delivery != "active" || !opaqueValue(f.authentication.IdentityRevision, 256) {
		return empty, ErrGrantDenied
	}
	now := time.Now().UTC()
	until := minTime(started.Add(2*time.Second), p.ExpiresAt).UTC()
	if !until.After(now) {
		return empty, ErrConnectionUnavailable
	}
	return NativeBrowserContext{p, f.authentication.ProviderRef, f.authentication.Issuer, f.authentication.RecipientClientRef, f.authentication.ExternalOrganizationRef, f.authentication.IdentityRevision, now, until}, nil
}
