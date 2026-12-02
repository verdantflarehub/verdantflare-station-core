package identity

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestSelfMCPRequestValidation(t *testing.T) {
	in := MCPCredentialRequest{"My desktop", "workbuddy", 30}
	if !validCredentialRequest(in) {
		t.Fatal("valid request rejected")
	}
	for _, bad := range []MCPCredentialRequest{{"", "workbuddy", 30}, {" leading", "workbuddy", 30}, {"bad\nlabel", "workbuddy", 30}, {strings.Repeat("中", 81), "workbuddy", 30}, {"label", "unknown", 30}, {"label", "codex", 0}, {"label", "antigravity", 365}} {
		if validCredentialRequest(bad) {
			t.Fatal("invalid request accepted")
		}
	}
}

func TestSelfMCPCredentialMemberLifecycle(t *testing.T) {
	ctx := context.Background()
	p := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, p, station); err != nil {
		t.Fatal(err)
	}
	s, err := New(p, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	password := uuid.NewString() + uuid.NewString()
	admin, err := s.Bootstrap(ctx, "bootstrap", BootstrapRequest{"owner", password, "Test organization"})
	if err != nil {
		t.Fatal(err)
	}
	memberID := uuid.Must(uuid.NewV7()).String()
	_, err = p.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,'member-test',password_hash FROM station.users WHERE user_id=$2`, memberID, admin.UserID)
	if err != nil {
		t.Fatal(err)
	}
	_, err = p.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, memberID, admin.OrganizationID)
	if err != nil {
		t.Fatal(err)
	}
	member, err := s.Login(ctx, "member-login", LoginRequest{"member-test", password, admin.OrganizationID})
	if err != nil {
		t.Fatal(err)
	}
	if len(member.Roles) != 1 || member.Roles[0] != "member" || len(member.Scopes) != 1 {
		t.Fatal("member received administrative claims")
	}
	if _, err = s.Me(ctx, "legacy", member.AccessToken); !errors.Is(err, Denied) {
		t.Fatal("legacy management identity accepted member")
	}
	actor, err := s.BusinessMe(ctx, "business", member.AccessToken)
	if err != nil || actor.UserID != memberID {
		t.Fatal("business member resolution failed", err)
	}
	in := MCPCredentialRequest{"WorkBuddy", "workbuddy", 30}
	key := uuid.NewString()
	first, err := s.CreateMCPCredential(ctx, "create", member.AccessToken, key, in)
	if err != nil || !first.Created || first.Secret == "" {
		t.Fatal("create failed", err)
	}
	retry, err := s.CreateMCPCredential(ctx, "retry", member.AccessToken, key, in)
	if err != nil || retry.Created || retry.Secret != "" || retry.Credential.ID != first.Credential.ID {
		t.Fatal("retry leaked or duplicated secret", err)
	}
	in.Label = "changed"
	if _, err = s.CreateMCPCredential(ctx, "changed", member.AccessToken, key, in); !errors.Is(err, Conflict) {
		t.Fatal("same key accepted different request")
	}
	resolved, err := s.BusinessMe(ctx, "mcp", first.Secret)
	if err != nil || resolved.UserID != memberID || resolved.Roles[0] != "member" {
		t.Fatal("new credential identity failed", err)
	}
	if _, err = s.Me(ctx, "management", first.Secret); !errors.Is(err, Denied) {
		t.Fatal("business credential entered legacy administration")
	}
	if _, err = s.CreateMCPCredential(ctx, "recursive", first.Secret, uuid.NewString(), in); !errors.Is(err, Denied) {
		t.Fatal("MCP token minted another token")
	}
	page, err := s.ListMCPCredentials(ctx, member.AccessToken, "", 50)
	if err != nil || len(page.Items) != 1 {
		t.Fatal("list failed", err)
	}
	b, _ := json.Marshal(page)
	if strings.Contains(string(b), first.Secret) || strings.Contains(string(b), "token_hash") {
		t.Fatal("metadata leaked secret")
	}
	if _, err = s.RevokeMCPCredential(ctx, "foreign", admin.AccessToken, first.Credential.ID, 1); !errors.Is(err, Denied) {
		t.Fatal("another owner revoked credential")
	}
	if _, err = s.RevokeMCPCredential(ctx, "revision", member.AccessToken, first.Credential.ID, 2); !errors.Is(err, Conflict) {
		t.Fatal("wrong revision accepted")
	}
	revoked, err := s.RevokeMCPCredential(ctx, "revoke", member.AccessToken, first.Credential.ID, 1)
	if err != nil || revoked.RevokedAt == nil || revoked.Revision != 2 {
		t.Fatal("revoke failed", err)
	}
	if _, err = s.BusinessMe(ctx, "after-revoke", first.Secret); !errors.Is(err, Revoked) {
		t.Fatal("revoked credential still works")
	}
	if _, err = s.BusinessMe(ctx, "browser-remains", member.AccessToken); err != nil {
		t.Fatal("revocation invalidated browser", err)
	}
	if _, err = s.RevokeMCPCredential(ctx, "repeat-revoke", member.AccessToken, first.Credential.ID, 1); err != nil {
		t.Fatal("repeated revoke failed", err)
	}

	// Concurrent retries must return only one original secret and one row.
	in.Label = "Codex"
	in.ClientID = "codex"
	key = uuid.NewString()
	var wg sync.WaitGroup
	var mu sync.Mutex
	created := 0
	failures := 0
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			v, e := s.CreateMCPCredential(ctx, "concurrent", member.AccessToken, key, in)
			mu.Lock()
			defer mu.Unlock()
			if e != nil {
				failures++
			}
			if v.Created {
				created++
			}
		}()
	}
	wg.Wait()
	if created != 1 || failures != 0 {
		t.Fatalf("concurrent issuance created=%d failures=%d", created, failures)
	}
	page, err = s.ListMCPCredentials(ctx, member.AccessToken, "", 50)
	if err != nil || len(page.Items) != 2 {
		t.Fatal("concurrent request duplicated rows", err)
	}
	if _, err = p.Exec(ctx, `UPDATE station.memberships SET active=false WHERE user_id=$1`, memberID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.CreateMCPCredential(ctx, "disabled", member.AccessToken, uuid.NewString(), in); !errors.Is(err, Denied) {
		t.Fatal("disabled member created credential")
	}
}

func TestSelfMCPCredentialAdminCannotUseManagedTokenForManagement(t *testing.T) {
	ctx := context.Background()
	p := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, p, station); err != nil {
		t.Fatal(err)
	}
	s, err := New(p, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	a, err := s.Bootstrap(ctx, "bootstrap", BootstrapRequest{"owner", uuid.NewString() + uuid.NewString(), "Test"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateMCPCredential(ctx, "create", a.AccessToken, uuid.NewString(), MCPCredentialRequest{"Desktop", "antigravity", 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.Me(ctx, "management", v.Secret); !errors.Is(err, Denied) {
		t.Fatal("self-managed admin credential reached legacy management")
	}
	if _, err = s.Refresh(ctx, "refresh", v.Secret); !errors.Is(err, Denied) {
		t.Fatal("self-managed credential refreshed")
	}
	if _, err = s.ListMCPCredentials(ctx, v.Secret, "", 50); !errors.Is(err, Denied) {
		t.Fatal("self-managed token enumerated credentials")
	}
	if _, err = s.BusinessMe(ctx, "use", v.Secret); err != nil {
		t.Fatal("valid business credential failed", err)
	}
}
