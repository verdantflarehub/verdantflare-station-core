package desktopoauth

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"time"
)

// browserHandoffBinding is the durable, server-selected intent. None of these
// expected values may be reconstructed from a browser callback. Only its
// nonce digest is required to validate a returned proof; no browser credential
// or Login cookie belongs in either this value or the provider response.
type browserHandoffBinding struct {
	ProviderRef             string
	Issuer                  string
	RecipientClientRef      string
	StationID               string
	LocalOrganizationID     string
	ExternalOrganizationRef string
	IntentID                string
	NonceHash               []byte
	CreatedAt               time.Time
	ExpiresAt               time.Time
}

// browserHandoffProof is a domain result from a separately authenticated
// provider exchange, NOT a new wire format or a browser JSON import contract.
// The future transport must map the actual Hub delivery to these facts only
// after verifying its registered service peer and strict bounded response.
type browserHandoffProof struct {
	BrowserAuthentication
	ProtocolVersion string
	EventRef        string
	IntentID        string
	Nonce           string
	Active          bool
	IssuedAt        time.Time
	ExpiresAt       time.Time
	LoginExpiresAt  time.Time
	CheckedAt       time.Time
}

// validateBrowserHandoffProof is deliberately not a session issuer: successful
// validation must still be followed by the durable intent/event single-use
// transaction and live immutable local member/mapping checks. It cannot make a
// provider proof supplied by a public caller trustworthy.
func validateBrowserHandoffProof(binding browserHandoffBinding, proof browserHandoffProof, callStarted, now time.Time) error {
	if len(binding.NonceHash) != sha256.Size || !connectionIDValid(binding.IntentID) ||
		!connectionIDValid(binding.StationID) || !connectionIDValid(binding.LocalOrganizationID) ||
		!contextIdentifier.MatchString(binding.ProviderRef) || !opaqueValue(binding.Issuer, 256) ||
		!contextIdentifier.MatchString(binding.RecipientClientRef) || !opaqueValue(binding.ExternalOrganizationRef, 256) ||
		binding.CreatedAt.IsZero() || binding.CreatedAt.After(now) ||
		!binding.ExpiresAt.After(now) || binding.ExpiresAt.After(binding.CreatedAt.Add(5*time.Minute)) ||
		callStarted.After(now) || now.Sub(callStarted) > 5*time.Second {
		return ErrGrantDenied
	}
	if proof.ProtocolVersion != "1" || !proof.Active || proof.IntentID != binding.IntentID ||
		proof.ProviderRef != binding.ProviderRef || proof.Issuer != binding.Issuer ||
		proof.RecipientClientRef != binding.RecipientClientRef || proof.StationID != binding.StationID ||
		proof.LocalOrganizationID != binding.LocalOrganizationID || proof.ExternalOrganizationRef != binding.ExternalOrganizationRef ||
		!opaqueValue(proof.EventRef, 256) || !opaqueValue(proof.SubjectRef, 256) || !opaqueValue(proof.CenterUserRef, 256) ||
		!opaqueValue(proof.AuthenticationRef, 256) || proof.AuthenticationEpoch < 1 || !opaqueValue(proof.IdentityRevision, 256) {
		return ErrGrantDenied
	}
	// Canonical nonce encoding avoids accepting equivalent textual spellings;
	// compare only fixed-length digests and never include the nonce in errors.
	if len(proof.Nonce) != 43 {
		return ErrGrantDenied
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(proof.Nonce)
	if err != nil || len(raw) != 32 || base64.RawURLEncoding.EncodeToString(raw) != proof.Nonce {
		return ErrGrantDenied
	}
	digest := sha256.Sum256([]byte(proof.Nonce))
	if subtle.ConstantTimeCompare(digest[:], binding.NonceHash) != 1 {
		return ErrGrantDenied
	}
	if proof.IssuedAt.IsZero() || proof.IssuedAt.Before(binding.CreatedAt.Add(-5*time.Second)) || proof.IssuedAt.After(now.Add(5*time.Second)) ||
		!proof.ExpiresAt.After(now) || !proof.ExpiresAt.After(proof.IssuedAt) || proof.ExpiresAt.After(proof.IssuedAt.Add(time.Minute)) ||
		proof.ExpiresAt.After(binding.ExpiresAt) || proof.ExpiresAt.After(proof.LoginExpiresAt) ||
		!proof.LoginExpiresAt.After(now) || proof.CheckedAt.Before(callStarted.Add(-5*time.Second)) ||
		proof.CheckedAt.After(now.Add(5*time.Second)) {
		return ErrGrantDenied
	}
	return nil
}
