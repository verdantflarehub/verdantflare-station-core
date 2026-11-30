package desktopoauth

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
)

func TestControlMemberDirectoryConfiguration(t *testing.T) {
	in, _ := controlTestIntent(t)
	p, err := NewControlHandoffProvider(controlTestConfig(in, ControlHandoffTLS{}))
	if err != nil {
		t.Fatal(err)
	}
	for _, route := range []string{"", "https://other.invalid/members", "/other/members", "/internal/agent-handoff/../users", "/internal/agent-handoff/v1//members", "/internal/agent-handoff/v1/members/", "/internal/agent-handoff/v1/members?x=1", "/internal/agent-handoff/v1/%6dembers"} {
		if _, err := NewControlMemberDirectory(p, route); err == nil {
			t.Fatal("uncontrolled route accepted")
		}
	}
	if _, err := NewControlMemberDirectory(nil, "/internal/agent-handoff/v1/members"); err == nil {
		t.Fatal("nil provider accepted")
	}
}

// Explicit protocol peer: this exercises the consumer, not the real provider.
func TestControlMemberDirectoryTLS(t *testing.T) {
	pki := controlTestPKI(t)
	in, _ := controlTestIntent(t)
	q := identity.DirectoryQuery{StationID: in.StationID, LocalOrganizationID: in.LocalOrganizationID,
		SubjectRef: "fixture-subject", ExternalOrganizationRef: in.ExternalOrganizationRef, Revision: "7"}
	const route = "/internal/agent-handoff/v1/directory/members/check"
	var mode atomic.Value
	mode.Store("active")
	var calls atomic.Int64
	srv := controlTestServer(t, pki, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		// Decode the actual provider wire shape independently of consumer tags.
		var request struct {
			ProtocolVersion         int    `json:"protocol_version"`
			ProviderRef             string `json:"provider_ref"`
			RecipientClientRef      string `json:"recipient_client_ref"`
			StationID               string `json:"station_id"`
			LocalOrganizationRef    string `json:"target_local_organization_ref"`
			ExternalOrganizationRef string `json:"external_organization_ref"`
			SubjectRef              string `json:"subject_ref"`
			IdentityRevision        string `json:"expected_identity_revision"`
		}
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		if r.URL.Path != route || decoder.Decode(&request) != nil ||
			request.ProtocolVersion != 1 || request.ProviderRef != controlHandoffProviderRef || request.RecipientClientRef != in.RecipientClientRef ||
			request.StationID != q.StationID || request.LocalOrganizationRef != q.LocalOrganizationID || request.SubjectRef != q.SubjectRef ||
			request.ExternalOrganizationRef != q.ExternalOrganizationRef || request.IdentityRevision != q.Revision {
			t.Error("request lost registered binding")
			w.WriteHeader(400)
			return
		}
		now := time.Now().UTC()
		out := controlMemberResponse{1, controlHandoffProviderRef, in.RecipientClientRef,
			q.StationID, q.LocalOrganizationID, q.SubjectRef, "fixture-center", q.ExternalOrganizationRef, q.Revision, true, now}
		switch mode.Load().(string) {
		case "denied":
			w.WriteHeader(403)
			return
		case "revision-denied":
			w.WriteHeader(409)
			return
		case "unavailable":
			w.WriteHeader(503)
			return
		case "wrong-subject":
			out.SubjectRef = "other"
		case "wrong-org":
			out.ExternalOrganizationRef = "other"
		case "wrong-revision":
			out.IdentityRevision = "8"
		case "expired":
			out.CheckedAt = now.Add(-3 * time.Second)
		case "future-time":
			out.CheckedAt = now.Add(3 * time.Second)
		case "malformed":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"active":true,"active":true}`))
			return
		}
		controlWriteJSON(w, out)
	})
	c := controlTestConfig(in, pki.material)
	c.Origin = srv.URL
	p, err := NewControlHandoffProvider(c)
	if err != nil {
		t.Fatal(err)
	}
	d, err := NewControlMemberDirectory(p, route)
	if err != nil {
		t.Fatal(err)
	}
	for _, scenario := range []string{"active", "denied", "revision-denied", "unavailable", "wrong-subject", "wrong-org", "wrong-revision", "expired", "future-time", "malformed", "active"} {
		mode.Store(scenario)
		before := calls.Load()
		out, err := d.LookupMember(t.Context(), q)
		if calls.Load() != before+1 {
			t.Fatal("lookup cached or retried")
		}
		switch scenario {
		case "active":
			if err != nil || !out.Active || out.DirectoryQuery != q {
				t.Fatalf("valid member rejected: %v", err)
			}
		case "denied", "revision-denied":
			if err != nil || out.Active {
				t.Fatal("denial lost or converted to outage")
			}
		default:
			if err == nil || out.Active {
				t.Fatalf("unsafe response accepted: %s", scenario)
			}
		}
	}
	bad, before := q, calls.Load()
	bad.ExternalOrganizationRef = "other"
	if out, err := d.LookupMember(t.Context(), bad); err != nil || out.Active || calls.Load() != before {
		t.Fatal("unregistered query reached provider")
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if out, err := d.LookupMember(ctx, q); err == nil || out.Active {
		t.Fatal("cancelled lookup succeeded")
	}
}
