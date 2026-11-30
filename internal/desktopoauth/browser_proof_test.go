package desktopoauth

import (
	"errors"
	"strings"
	"testing"
	"time"
)

func browserProofFixture(t *testing.T) (browserHandoffBinding, browserHandoffProof, time.Time) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	nonce, hash, err := grantSecret()
	if err != nil {
		t.Fatal(err)
	}
	b := browserHandoffBinding{ProviderRef: "fixture-provider", Issuer: "https://login.example.invalid", RecipientClientRef: "fixture-recipient",
		StationID: revocationID(), LocalOrganizationID: revocationID(), ExternalOrganizationRef: "fixture-external-org", IntentID: revocationID(),
		NonceHash: hash, CreatedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	p := browserHandoffProof{BrowserAuthentication: BrowserAuthentication{ProviderRef: b.ProviderRef, Issuer: b.Issuer,
		RecipientClientRef: b.RecipientClientRef, StationID: b.StationID, LocalOrganizationID: b.LocalOrganizationID,
		SubjectRef: "fixture-subject", CenterUserRef: "fixture-center-user", ExternalOrganizationRef: b.ExternalOrganizationRef,
		AuthenticationRef: "fixture-authentication", AuthenticationEpoch: 1, IdentityRevision: "fixture-revision"},
		ProtocolVersion: "1", EventRef: "fixture-event", IntentID: b.IntentID, Nonce: nonce, Active: true, IssuedAt: now, ExpiresAt: now.Add(time.Minute),
		LoginExpiresAt: now.Add(time.Hour), CheckedAt: now}
	return b, p, now
}

func TestBrowserHandoffProofRejectsBindingAndAuthenticationForgery(t *testing.T) {
	mutations := map[string]func(*browserHandoffProof){
		"version":        func(p *browserHandoffProof) { p.ProtocolVersion = "2" },
		"inactive":       func(p *browserHandoffProof) { p.Active = false },
		"intent":         func(p *browserHandoffProof) { p.IntentID = revocationID() },
		"provider":       func(p *browserHandoffProof) { p.ProviderRef = "other" },
		"issuer":         func(p *browserHandoffProof) { p.Issuer = "https://other.example.invalid" },
		"recipient":      func(p *browserHandoffProof) { p.RecipientClientRef = "other" },
		"station":        func(p *browserHandoffProof) { p.StationID = revocationID() },
		"local-org":      func(p *browserHandoffProof) { p.LocalOrganizationID = revocationID() },
		"external-org":   func(p *browserHandoffProof) { p.ExternalOrganizationRef = "other" },
		"event":          func(p *browserHandoffProof) { p.EventRef = "" },
		"subject":        func(p *browserHandoffProof) { p.SubjectRef = "" },
		"center-user":    func(p *browserHandoffProof) { p.CenterUserRef = "" },
		"authentication": func(p *browserHandoffProof) { p.AuthenticationRef = "" },
		"epoch":          func(p *browserHandoffProof) { p.AuthenticationEpoch = 0 },
		"revision":       func(p *browserHandoffProof) { p.IdentityRevision = "" },
		"wrong-nonce":    func(p *browserHandoffProof) { p.Nonce = strings.Repeat("A", 43) },
		"padded-nonce":   func(p *browserHandoffProof) { p.Nonce += "=" },
		"oversize-nonce": func(p *browserHandoffProof) { p.Nonce = strings.Repeat("A", 4097) },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			b, p, now := browserProofFixture(t)
			if err := validateBrowserHandoffProof(b, p, now, now); err != nil {
				t.Fatal("valid fixture rejected", err)
			}
			mutate(&p)
			if err := validateBrowserHandoffProof(b, p, now, now); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("forged binding accepted")
			}
		})
	}
}

func TestBrowserHandoffProofLimitsFreshnessAndLifetime(t *testing.T) {
	for _, scenario := range []string{"expired", "proof-too-long", "after-intent", "after-login", "future-issued", "before-intent", "stale-check", "future-check", "expired-intent", "long-intent", "long-call", "future-call", "nonce-hash"} {
		t.Run(scenario, func(t *testing.T) {
			b, p, now := browserProofFixture(t)
			started := now
			switch scenario {
			case "expired":
				p.ExpiresAt = now
			case "proof-too-long":
				p.ExpiresAt = now.Add(61 * time.Second)
			case "after-intent":
				b.ExpiresAt = now.Add(59 * time.Second)
			case "after-login":
				p.LoginExpiresAt = now.Add(59 * time.Second)
			case "future-issued":
				p.IssuedAt = now.Add(6 * time.Second)
			case "before-intent":
				p.IssuedAt = b.CreatedAt.Add(-6 * time.Second)
			case "stale-check":
				p.CheckedAt = now.Add(-6 * time.Second)
			case "future-check":
				p.CheckedAt = now.Add(6 * time.Second)
			case "expired-intent":
				b.ExpiresAt = now
			case "long-intent":
				b.CreatedAt = now.Add(-5 * time.Minute)
			case "long-call":
				started = now.Add(-6 * time.Second)
			case "future-call":
				started = now.Add(time.Second)
			case "nonce-hash":
				b.NonceHash = nil
			}
			if err := validateBrowserHandoffProof(b, p, started, now); !errors.Is(err, ErrGrantDenied) {
				t.Fatal("invalid lifetime accepted")
			}
		})
	}
}
