package identity

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func strPtr(v string) *string { return &v }

func TestSelfMCPRequestValidation(t *testing.T) {
	in := MCPCredentialRequest{"My desktop", strPtr("workbuddy"), 30}
	if client, ok := normalizeCredentialRequest(in); !ok || client != "workbuddy" {
		t.Fatal("valid request rejected")
	}
	for _, ttl := range []int{7, 30, 90, 180, 365} {
		if client, ok := normalizeCredentialRequest(MCPCredentialRequest{"Generic", nil, ttl}); !ok || client != "mcp" {
			t.Fatal("omitted client_id must normalize to mcp", ttl)
		}
	}
	for _, client := range []string{"mcp", "workbuddy", "codex", "antigravity"} {
		if got, ok := normalizeCredentialRequest(MCPCredentialRequest{"Generic", strPtr(client), 90}); !ok || got != client {
			t.Fatal("known client rejected", client)
		}
	}
	for _, bad := range []MCPCredentialRequest{{"", strPtr("workbuddy"), 30}, {" leading", strPtr("workbuddy"), 30}, {"bad\nlabel", strPtr("workbuddy"), 30}, {strings.Repeat("中", 81), strPtr("workbuddy"), 30}, {"label", strPtr("unknown"), 30}, {"label", strPtr(""), 30}, {"label", strPtr("MCP"), 30}, {"label", strPtr("codex"), 0}, {"label", nil, 1}, {"label", nil, 60}, {"label", nil, 366}} {
		if _, ok := normalizeCredentialRequest(bad); ok {
			t.Fatal("invalid request accepted", bad.Label, bad.TTLDays)
		}
	}
}

// Omitted client_id hashes exactly like an explicit "mcp"; explicit legacy
// clients keep the pre-0038 digest (json.Marshal of the old string struct).
func TestSelfMCPRequestDigestCompatibility(t *testing.T) {
	omitted := credentialRequestDigest("Generic", DefaultMCPClientID, 90)
	explicit := credentialRequestDigest("Generic", "mcp", 90)
	if omitted != explicit {
		t.Fatal("omitted and explicit mcp digests differ")
	}
	legacy, _ := json.Marshal(struct {
		Label    string `json:"label"`
		ClientID string `json:"client_id"`
		TTLDays  int    `json:"ttl_days"`
	}{"WorkBuddy", "workbuddy", 30})
	if credentialRequestDigest("WorkBuddy", "workbuddy", 30) != sha256.Sum256(legacy) {
		t.Fatal("legacy three-client request digest changed")
	}
	if credentialRequestDigest("Generic", "mcp", 90) == credentialRequestDigest("Generic", "mcp", 180) {
		t.Fatal("digest ignores ttl")
	}
}

func TestTokenDisplayPrefixAndWireShape(t *testing.T) {
	secret := "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_abcd"
	if got := TokenDisplayPrefix(secret); got != "vfs_••••abcd" || utf8.RuneCountInString(got) > 24 || strings.Contains(got, secret[:8]) {
		t.Fatal("unexpected display prefix", got)
	}
	raw, err := json.Marshal(MCPCredential{ID: "id", Label: "l", ClientID: "mcp"})
	if err != nil {
		t.Fatal(err)
	}
	var keys map[string]json.RawMessage
	if err = json.Unmarshal(raw, &keys); err != nil {
		t.Fatal(err)
	}
	want := []string{"credential_id", "label", "client_id", "token_prefix", "created_at", "expires_at", "last_used_at", "revoked_at", "deleted_at", "revision", "can_copy"}
	if len(keys) != len(want) {
		t.Fatalf("credential wire shape has %d keys: %s", len(keys), raw)
	}
	for _, k := range want {
		if _, ok := keys[k]; !ok {
			t.Fatal("missing key", k)
		}
	}
	if string(keys["can_copy"]) != "false" {
		t.Fatal("default can_copy must serialize as false", string(keys["can_copy"]))
	}
	for _, k := range []string{"last_used_at", "revoked_at", "deleted_at"} {
		if string(keys[k]) != "null" {
			t.Fatal("nullable timestamp must serialize as null", k)
		}
	}
	probe, _ := json.Marshal(MCPCredentialProbe{OK: true, Status: "active", CredentialID: "x"})
	if !strings.Contains(string(probe), `"ok":true`) || !strings.Contains(string(probe), `"status":"active"`) || !strings.Contains(string(probe), `"credential_id":"x"`) || !strings.Contains(string(probe), `"expires_at"`) {
		t.Fatal("probe wire shape", string(probe))
	}
	deleted, _ := json.Marshal(MCPCredentialDeletion{true, "x"})
	if string(deleted) != `{"deleted":true,"credential_id":"x"}` {
		t.Fatal("delete wire shape", string(deleted))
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
	if err = s.SetMCPCredentialEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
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
	in := MCPCredentialRequest{"WorkBuddy", strPtr("workbuddy"), 30}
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
	in.ClientID = strPtr("codex")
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
	if err != nil || len(page.Items) != 1 || page.Items[0].Label != "Codex" || !page.Items[0].CanCopy {
		t.Fatal("active-only list expected 1 copyable row after first was revoked", page.Items, err)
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
	if err = s.SetMCPCredentialEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	a, err := s.Bootstrap(ctx, "bootstrap", BootstrapRequest{"owner", uuid.NewString() + uuid.NewString(), "Test"})
	if err != nil {
		t.Fatal(err)
	}
	v, err := s.CreateMCPCredential(ctx, "create", a.AccessToken, uuid.NewString(), MCPCredentialRequest{"Desktop", strPtr("antigravity"), 7})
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
