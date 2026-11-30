package desktopoauth

import (
	"errors"
	"testing"
	"time"
)

func TestNativeContextUsesLiveProviderAndExactBusinessIdentity(t *testing.T) {
	f := newBrowserFixture(t)
	out, e := f.browser.NativeContext(t.Context(), f.secret)
	if e != nil || out.Kind != "business_browser" || out.SessionID != f.id || out.ProviderRef != "fixture-provider" || out.IdentityRevision != "fixture-revision" || out.ExternalOrganizationRef != "fixture-external-org" || !out.ValidUntil.After(time.Now()) || out.ValidUntil.After(out.CheckedAt.Add(2*time.Second)) {
		t.Fatal("native identity context", e)
	}
	if f.provider.calls.Load() != 1 {
		t.Fatal("provider not rechecked")
	}
	if e = f.browser.RevokeBrowser(t.Context(), f.secret); e != nil {
		t.Fatal(e)
	}
	if _, e = f.browser.NativeContext(t.Context(), f.secret); !errors.Is(e, ErrGrantDenied) {
		t.Fatal("revoked identity accepted", e)
	}
}
