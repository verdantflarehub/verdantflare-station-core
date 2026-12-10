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

func localMembersFixture(t *testing.T) (*Service, Session) {
	t.Helper()
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	s, err := New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = s.SetMCPCredentialEncryptionKey([]byte("11223344556677889900aabbccddeeff")); err != nil {
		t.Fatal(err)
	}
	admin, err := s.Bootstrap(ctx, "member-bootstrap", BootstrapRequest{"member-owner", uuid.NewString(), "Member tests"})
	if err != nil {
		t.Fatal(err)
	}
	return s, admin
}
func TestLocalMemberRequestValidation(t *testing.T) {
	if !validLocalUsername("member.name") || !validMemberPassword("test-password-12") || !validMemberPassword(strings.Repeat("中", 12)) {
		t.Fatal("valid input rejected")
	}
	for _, name := range []string{"ab", " leading", "a/b", "a\nname", strings.Repeat("a", 65)} {
		if validLocalUsername(name) {
			t.Fatal("invalid username accepted")
		}
	}
	for _, p := range []string{strings.Repeat("x", 11), strings.Repeat("x", 73), strings.Repeat("中", 25), string([]byte{0xff})} {
		if validMemberPassword(p) {
			t.Fatal("invalid password accepted")
		}
	}
	if !localMemberKey(uuid.NewString()) || localMemberKey("arbitrary") {
		t.Fatal("operation key validation")
	}
}
func TestLocalMemberActivationLifecycle(t *testing.T) {
	s, admin := localMembersFixture(t)
	ctx := t.Context()
	key := uuid.NewString()
	first, err := s.CreateLocalMember(ctx, "create", admin.AccessToken, key, LocalMemberRequest{"New-Member"})
	if err != nil || !first.Created || first.Member.Status != "pending" || first.Member.Username != "new-member" || len(first.ActivationCode) != 43 {
		t.Fatal("pending member creation failed", err)
	}
	page, err := s.ListLocalMembers(ctx, admin.AccessToken, "", 50)
	if err != nil || len(page.Items) != 1 {
		t.Fatal("member list", err)
	}
	data, _ := json.Marshal(page)
	if strings.Contains(string(data), first.ActivationCode) || strings.Contains(string(data), "activation_hash") {
		t.Fatal("metadata leaked a secret")
	}
	retry, err := s.CreateLocalMember(ctx, "retry", admin.AccessToken, key, LocalMemberRequest{"new-member"})
	if err != nil || retry.Created || retry.ActivationCode != "" || retry.Member.UserID != first.Member.UserID {
		t.Fatal("idempotent retry failed", err)
	}
	for _, request := range []struct{ key, name string }{{key, "another-name"}, {uuid.NewString(), "new-member"}, {uuid.NewString(), admin.Username}} {
		if _, err := s.CreateLocalMember(ctx, "conflict", admin.AccessToken, request.key, LocalMemberRequest{request.name}); !errors.Is(err, Conflict) {
			t.Fatal("username or key conflict accepted", err)
		}
	}
	password := uuid.NewString()
	if _, err = s.Login(ctx, "pending-login", LoginRequest{"new-member", password, ""}); !errors.Is(err, Unauthenticated) {
		t.Fatal("pending member could sign in", err)
	}
	if _, err = s.ActivateLocalMember(ctx, "wrong", MemberActivationRequest{"new-member", strings.Repeat("x", 43), password}); !errors.Is(err, ActivationInvalid) {
		t.Fatal("wrong activation accepted", err)
	}
	if _, err = s.ActivateLocalMember(ctx, "short", MemberActivationRequest{"new-member", first.ActivationCode, "short"}); !errors.Is(err, Invalid) {
		t.Fatal("short password accepted", err)
	}
	active, err := s.ActivateLocalMember(ctx, "activate", MemberActivationRequest{"NEW-MEMBER", first.ActivationCode, password})
	if err != nil || !active.Activated {
		t.Fatal("activation failed", err)
	}
	if _, err = s.ActivateLocalMember(ctx, "replay", MemberActivationRequest{"new-member", first.ActivationCode, password}); !errors.Is(err, ActivationInvalid) {
		t.Fatal("activation replay accepted", err)
	}
	member, err := s.Login(ctx, "member-login", LoginRequest{"new-member", password, ""})
	if err != nil || len(member.Roles) != 1 || member.Roles[0] != "member" || len(member.Scopes) != 1 {
		t.Fatal("member sign-in or claims failed", err)
	}
	if _, err = s.Me(ctx, "legacy-management", member.AccessToken); !errors.Is(err, Denied) {
		t.Fatal("ordinary member received legacy administration", err)
	}
	if _, err = s.CreateLocalMember(ctx, "member-manage", member.AccessToken, uuid.NewString(), LocalMemberRequest{"forbidden"}); !errors.Is(err, Denied) {
		t.Fatal("member managed members", err)
	}
	credential, err := s.CreateMCPCredential(ctx, "own-credential", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Member WorkBuddy", strPtr("workbuddy"), 7})
	if err != nil {
		t.Fatal("new member could not create own credential", err)
	}
	if principal, err := s.BusinessMe(ctx, "member-mcp", credential.Secret); err != nil || principal.UserID != member.UserID || principal.OrganizationID != admin.OrganizationID || principal.Roles[0] != "member" {
		t.Fatal("MCP principal mismatch", err)
	}
	adminMCP, err := s.CreateMCPCredential(ctx, "admin-self", admin.AccessToken, uuid.NewString(), MCPCredentialRequest{"Admin", strPtr("codex"), 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ListLocalMembers(ctx, adminMCP.Secret, "", 50); !errors.Is(err, Denied) {
		t.Fatal("admin MCP entered member management", err)
	}
	if _, err = s.UpdateLocalMember(ctx, "own-admin", admin.AccessToken, admin.UserID, 1, false); !errors.Is(err, Denied) {
		t.Fatal("administrator disabled", err)
	}
	if _, err = s.UpdateLocalMember(ctx, "foreign", admin.AccessToken, uuid.Must(uuid.NewV7()).String(), 1, false); !errors.Is(err, Denied) {
		t.Fatal("foreign target accepted", err)
	}
	if _, err = s.UpdateLocalMember(ctx, "active-reset", admin.AccessToken, member.UserID, 2, true); !errors.Is(err, Conflict) {
		t.Fatal("activated member password takeover allowed", err)
	}
	if _, err = s.UpdateLocalMember(ctx, "old-revision", admin.AccessToken, member.UserID, 1, false); !errors.Is(err, Conflict) {
		t.Fatal("stale disable accepted", err)
	}
	result, err := s.UpdateLocalMember(ctx, "disable", admin.AccessToken, member.UserID, 2, false)
	if err != nil || result.Member.Status != "disabled" || result.Member.Revision != 3 {
		t.Fatal("disable failed", err)
	}
	var leftover int
	if err = s.Pool.QueryRow(ctx, `SELECT count(*) FROM station.self_mcp_credentials WHERE user_id=$1 AND organization_id=$2 AND (secret_ciphertext IS NOT NULL OR secret_key_id<>'')`, member.UserID, admin.OrganizationID).Scan(&leftover); err != nil || leftover != 0 {
		t.Fatal("member disable left recoverable ciphertext", leftover, err)
	}
	for _, token := range []string{member.AccessToken, credential.Secret} {
		if _, err = s.BusinessMe(ctx, "disabled", token); !errors.Is(err, Revoked) && !errors.Is(err, Denied) {
			t.Fatal("disabled member retained access", err)
		}
	}
	if _, err = s.BusinessMe(ctx, "unaffected", admin.AccessToken); err != nil {
		t.Fatal("admin session affected", err)
	}
	if _, err = s.BusinessMe(ctx, "unaffected-mcp", adminMCP.Secret); err != nil {
		t.Fatal("other credential affected", err)
	}
	if _, err = s.Login(ctx, "disabled-login", LoginRequest{"new-member", password, ""}); !errors.Is(err, Denied) {
		t.Fatal("disabled membership could sign in", err)
	}
}
func TestLocalMemberCodeRotationExpiryAndCancellation(t *testing.T) {
	s, admin := localMembersFixture(t)
	ctx := t.Context()
	password := uuid.NewString()
	first, err := s.CreateLocalMember(ctx, "create", admin.AccessToken, uuid.NewString(), LocalMemberRequest{"rotation-member"})
	if err != nil {
		t.Fatal(err)
	}
	next, err := s.UpdateLocalMember(ctx, "rotate", admin.AccessToken, first.Member.UserID, 1, true)
	if err != nil || next.ActivationCode == first.ActivationCode || next.ActivationCode == "" {
		t.Fatal("rotation failed", err)
	}
	if _, err = s.ActivateLocalMember(ctx, "old-code", MemberActivationRequest{first.Member.Username, first.ActivationCode, password}); !errors.Is(err, ActivationInvalid) {
		t.Fatal("old code remained usable", err)
	}
	if _, err = s.Pool.Exec(ctx, `UPDATE station.local_member_activations SET created_at=now()-interval '2 days',expires_at=now()-interval '1 day' WHERE user_id=$1`, first.Member.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ActivateLocalMember(ctx, "expired", MemberActivationRequest{first.Member.Username, next.ActivationCode, password}); !errors.Is(err, ActivationInvalid) {
		t.Fatal("expired code accepted", err)
	}
	renewed, err := s.UpdateLocalMember(ctx, "renew", admin.AccessToken, first.Member.UserID, 2, true)
	if err != nil || renewed.Member.Status != "pending" {
		t.Fatal("expired code renewal failed", err)
	}
	cancelled, err := s.UpdateLocalMember(ctx, "cancel", admin.AccessToken, first.Member.UserID, 3, false)
	if err != nil || cancelled.Member.Status != "disabled" {
		t.Fatal("pending cancellation failed", err)
	}
	if _, err = s.ActivateLocalMember(ctx, "cancelled", MemberActivationRequest{first.Member.Username, renewed.ActivationCode, password}); !errors.Is(err, ActivationInvalid) {
		t.Fatal("cancelled invitation accepted", err)
	}
	if _, err = s.UpdateLocalMember(ctx, "no-revive", admin.AccessToken, first.Member.UserID, 4, true); !errors.Is(err, Conflict) {
		t.Fatal("cancelled account revived", err)
	}
}
func TestLocalMemberConcurrentCreateAndActivation(t *testing.T) {
	s, admin := localMembersFixture(t)
	ctx := context.Background()
	key := uuid.NewString()
	var wg sync.WaitGroup
	var mu sync.Mutex
	var first LocalMemberCreation
	count := 0
	for range 4 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			out, err := s.CreateLocalMember(ctx, "parallel-create", admin.AccessToken, key, LocalMemberRequest{"concurrent-member"})
			if err != nil {
				t.Error("concurrent create failed", err)
				return
			}
			mu.Lock()
			defer mu.Unlock()
			if out.Created {
				count++
				first = out
			} else if out.ActivationCode != "" {
				t.Error("retry returned secret")
			}
		}()
	}
	wg.Wait()
	if count != 1 {
		t.Fatal("creation was duplicated")
	}
	successes := 0
	password := uuid.NewString()
	for range 3 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ActivateLocalMember(ctx, "parallel-activate", MemberActivationRequest{first.Member.Username, first.ActivationCode, password})
			mu.Lock()
			defer mu.Unlock()
			if err == nil {
				successes++
			} else if !errors.Is(err, ActivationInvalid) {
				t.Error("unexpected concurrent activation error", err)
			}
		}()
	}
	wg.Wait()
	if successes != 1 {
		t.Fatal("activation did not consume exactly once")
	}
}
