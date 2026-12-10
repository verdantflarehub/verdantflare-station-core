package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type accountFixture struct {
	pool    *pgxpool.Pool
	svc     *Service
	admin   Session
	pw      string
	station string
}

func newAccountFixture(t *testing.T, orgName string) accountFixture {
	t.Helper()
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
	if err = s.SetMCPCredentialEncryptionKey([]byte("abcdef0123456789abcdef0123456789")); err != nil {
		t.Fatal(err)
	}
	s.CoreVersion = "test-core"
	pw := "initial-password-" + uuid.NewString()[:8]
	admin, err := s.Bootstrap(ctx, "bootstrap", BootstrapRequest{"owner", pw, orgName})
	if err != nil {
		t.Fatal(err)
	}
	return accountFixture{p, s, admin, pw, station}
}

// addLocalUser inserts a local_password user sharing the admin's hash (password f.pw).
func (f accountFixture) addLocalUser(t *testing.T, username, org, role string) string {
	t.Helper()
	ctx := context.Background()
	id := uuid.Must(uuid.NewV7()).String()
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,$2,password_hash FROM station.users WHERE user_id=$3`, id, username, f.admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,$3)`, id, org, role); err != nil {
		t.Fatal(err)
	}
	return id
}

func (f accountFixture) addOrganization(t *testing.T, name string) string {
	t.Helper()
	id := uuid.Must(uuid.NewV7()).String()
	if _, err := f.pool.Exec(context.Background(), `INSERT INTO station.organizations(organization_id,name) VALUES($1,$2)`, id, name); err != nil {
		t.Fatal(err)
	}
	return id
}

// addFederatedSession creates a federated member with a native session token.
func (f accountFixture) addFederatedSession(t *testing.T, org string) string {
	t.Helper()
	ctx := context.Background()
	user := uuid.Must(uuid.NewV7()).String()
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash,identity_kind,provider_ref,provider_subject_ref) VALUES($1,$2,NULL,'federated','verdantflare-center',$3)`, user, "fed-"+user[len(user)-8:], "subject-"+user); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'admin')`, user, f.addOrganization(t, "fed-admin-"+user)); err == nil {
		t.Fatal("database admitted a federated Station administrator")
	}
	tokenValue, hash, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version) VALUES($1,$2,$3,$4,now(),now()+interval '1 hour',0)`, uuid.Must(uuid.NewV7()).String(), user, org, hash); err != nil {
		t.Fatal(err)
	}
	return tokenValue
}

func (f accountFixture) count(t *testing.T, sql string, args ...any) int {
	t.Helper()
	var n int
	if err := f.pool.QueryRow(context.Background(), sql, args...).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n
}

func isFault(err error) bool {
	var fault Fault
	return err == nil || errors.As(err, &fault)
}

func TestChangePasswordRevokesOtherBrowserSessionsOnly(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Org A")
	s := f.svc
	second, err := s.Login(ctx, "second", LoginRequest{"owner", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	orgB := f.addOrganization(t, "Org B")
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'admin')`, f.admin.UserID, orgB); err != nil {
		t.Fatal(err)
	}
	other, err := s.Login(ctx, "other-org", LoginRequest{"owner", f.pw, orgB})
	if err != nil || other.OrganizationID != orgB {
		t.Fatal(err)
	}
	mcp, err := s.CreateMCPCredential(ctx, "mcp", f.admin.AccessToken, uuid.NewString(), MCPCredentialRequest{"Generic", nil, 30})
	if err != nil {
		t.Fatal(err)
	}
	newPW := "brand-new-password-1"
	for _, bad := range []PasswordChangeRequest{{f.pw, "short"}, {f.pw, f.pw}, {"", newPW}, {f.pw, strings.Repeat("a", 73)}, {f.pw, strings.Repeat("中", 11)}} {
		if _, err = s.ChangePassword(ctx, "invalid", f.admin.AccessToken, bad); !errors.Is(err, Invalid) {
			t.Fatal("invalid change not rejected", err)
		}
	}
	if _, err = s.ChangePassword(ctx, "mcp", mcp.Secret, PasswordChangeRequest{f.pw, newPW}); !errors.Is(err, Denied) {
		t.Fatal("self_mcp changed password", err)
	}
	if _, err = s.ChangePassword(ctx, "wrong", f.admin.AccessToken, PasswordChangeRequest{"wrong-password", newPW}); !errors.Is(err, Unauthenticated) {
		t.Fatal("wrong current password", err)
	}
	if n := f.count(t, `SELECT failed_logins FROM station.users WHERE user_id=$1`, f.admin.UserID); n != 1 {
		t.Fatal("failed attempt not persisted", n)
	}
	if _, err = s.Me(ctx, "second-still-valid", second.AccessToken); err != nil {
		t.Fatal("failed attempt revoked sessions", err)
	}
	var versionBefore int64
	if err = f.pool.QueryRow(ctx, `SELECT revocation_version FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&versionBefore); err != nil {
		t.Fatal(err)
	}
	out, err := s.ChangePassword(ctx, "change", f.admin.AccessToken, PasswordChangeRequest{f.pw, newPW})
	if err != nil || !out.Changed {
		t.Fatal("change failed", err)
	}
	if _, err = s.Me(ctx, "current", f.admin.AccessToken); err != nil {
		t.Fatal("current session revoked", err)
	}
	for _, token := range []string{second.AccessToken, other.AccessToken} {
		if _, err = s.Me(ctx, "other", token); !errors.Is(err, Revoked) {
			t.Fatal("other browser session survived", err)
		}
	}
	if _, err = s.BusinessMe(ctx, "mcp-after", mcp.Secret); err != nil {
		t.Fatal("self_mcp credential revoked by password change", err)
	}
	var versionAfter int64
	var failed int
	if err = f.pool.QueryRow(ctx, `SELECT revocation_version,failed_logins FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&versionAfter, &failed); err != nil || versionAfter != versionBefore || failed != 0 {
		t.Fatal("revocation version or counter changed", versionBefore, versionAfter, failed, err)
	}
	if _, err = s.Login(ctx, "old", LoginRequest{"owner", f.pw, ""}); !errors.Is(err, Unauthenticated) {
		t.Fatal("old password still accepted", err)
	}
	if _, err = s.Login(ctx, "new", LoginRequest{"owner", newPW, ""}); err != nil {
		t.Fatal("new password rejected", err)
	}
	if n := f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.password.change' AND outcome='succeeded' AND session_id=$1`, f.admin.SessionID); n != 1 {
		t.Fatal("success audit", n)
	}
	federated := f.addFederatedSession(t, f.admin.OrganizationID)
	if _, err = s.ChangePassword(ctx, "federated", federated, PasswordChangeRequest{"anything-here", newPW + "x"}); !errors.Is(err, Denied) {
		t.Fatal("federated identity changed password", err)
	}
}

func TestChangePasswordLockoutCommitsCountersAndAudits(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Lock Org")
	s := f.svc
	req := PasswordChangeRequest{"wrong-password", "brand-new-password-2"}
	for i := 1; i <= 4; i++ {
		if _, err := s.ChangePassword(ctx, "wrong", f.admin.AccessToken, req); !errors.Is(err, Unauthenticated) {
			t.Fatal("attempt", i, err)
		}
		if n := f.count(t, `SELECT failed_logins FROM station.users WHERE user_id=$1`, f.admin.UserID); n != i {
			t.Fatal("counter not committed", i, n)
		}
	}
	if _, err := s.ChangePassword(ctx, "fifth", f.admin.AccessToken, req); !errors.Is(err, Locked) {
		t.Fatal("fifth attempt", err)
	}
	var until time.Time
	if err := f.pool.QueryRow(ctx, `SELECT locked_until FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&until); err != nil {
		t.Fatal(err)
	}
	if d := time.Until(until); d < 14*time.Minute || d > 16*time.Minute {
		t.Fatal("lock period is not 15 minutes", d)
	}
	if f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.lock' AND user_id=$1`, f.admin.UserID) != 1 ||
		f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.password.change' AND outcome='denied' AND user_id=$1`, f.admin.UserID) != 5 {
		t.Fatal("lock/denied audits not committed")
	}
	correct := PasswordChangeRequest{f.pw, "brand-new-password-2"}
	if _, err := s.ChangePassword(ctx, "locked-correct", f.admin.AccessToken, correct); !errors.Is(err, Locked) {
		t.Fatal("correct password during lock", err)
	}
	var again time.Time
	var failed int
	if err := f.pool.QueryRow(ctx, `SELECT locked_until,failed_logins FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&again, &failed); err != nil || !again.Equal(until) || failed != 5 {
		t.Fatal("lock extended or counter changed", again, until, failed, err)
	}
	if _, err := s.Login(ctx, "login-locked", LoginRequest{"owner", f.pw, ""}); !errors.Is(err, Locked) {
		t.Fatal("login during lock", err)
	}
	// Simulated expiry of the lock period (database fixture only).
	if _, err := f.pool.Exec(ctx, `UPDATE station.users SET locked_until=now()-interval '1 second' WHERE user_id=$1`, f.admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ChangePassword(ctx, "after-lock", f.admin.AccessToken, correct); err != nil {
		t.Fatal("change after lock expiry", err)
	}
	if f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.unlock' AND user_id=$1`, f.admin.UserID) != 1 ||
		f.count(t, `SELECT failed_logins FROM station.users WHERE user_id=$1 AND locked_until IS NULL`, f.admin.UserID) != 0 {
		t.Fatal("unlock not recorded or counter not cleared")
	}
}

func TestChangePasswordAndSettingsAuditFailureRollBack(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Rollback Org")
	s := f.svc
	second, err := s.Login(ctx, "second", LoginRequest{"owner", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `CREATE FUNCTION station.inject_audit_failure() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  IF NEW.outcome='succeeded' AND NEW.action IN ('identity.password.change','station.settings.update') THEN
    RAISE EXCEPTION 'injected audit failure';
  END IF;
  RETURN NEW;
END $$;
CREATE TRIGGER inject_audit_failure BEFORE INSERT ON station.audit_events FOR EACH ROW EXECUTE FUNCTION station.inject_audit_failure();`); err != nil {
		t.Fatal(err)
	}
	var hashBefore string
	if err = f.pool.QueryRow(ctx, `SELECT password_hash FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&hashBefore); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ChangePassword(ctx, "audit-fail", f.admin.AccessToken, PasswordChangeRequest{f.pw, "brand-new-password-3"}); err == nil || isFault(err) {
		t.Fatal("audit failure did not abort", err)
	}
	var hashAfter string
	if err = f.pool.QueryRow(ctx, `SELECT password_hash FROM station.users WHERE user_id=$1`, f.admin.UserID).Scan(&hashAfter); err != nil || hashAfter != hashBefore {
		t.Fatal("password hash changed despite rollback", err)
	}
	if _, err = s.Me(ctx, "second", second.AccessToken); err != nil {
		t.Fatal("other session revoked despite rollback", err)
	}
	empty := ""
	if _, err = s.UpdateStationSettings(ctx, "settings-fail", f.admin.AccessToken, 1, StationSettingsUpdate{&empty}); err == nil || isFault(err) {
		t.Fatal("settings audit failure did not abort", err)
	}
	if n := f.count(t, `SELECT revision FROM station.configuration WHERE singleton`); n != 1 {
		t.Fatal("revision changed despite rollback", n)
	}
}

func TestChangePasswordConcurrentOldPasswordAtMostOneWins(t *testing.T) {
	f := newAccountFixture(t, "Race Org")
	s := f.svc
	b, err := s.Login(context.Background(), "b", LoginRequest{"owner", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
	defer cancel()
	var wg sync.WaitGroup
	results := make([]error, 3)
	var loginSession Session
	for i, token := range []string{f.admin.AccessToken, b.AccessToken} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, results[i] = s.ChangePassword(ctx, "race", token, PasswordChangeRequest{f.pw, "race-new-password-" + string(rune('a'+i))})
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		loginSession, results[2] = s.Login(ctx, "race-login", LoginRequest{"owner", f.pw, ""})
	}()
	wg.Wait()
	wins := 0
	for _, e := range results[:2] {
		if e == nil {
			wins++
		} else if !errors.Is(e, Revoked) && !errors.Is(e, Unauthenticated) {
			t.Fatal("unexpected concurrent error", e)
		}
	}
	if wins != 1 {
		t.Fatal("concurrent old-password changes must have exactly one winner", wins, results)
	}
	if results[2] == nil {
		if _, err = s.Me(ctx, "late-login", loginSession.AccessToken); !errors.Is(err, Revoked) {
			t.Fatal("old-password login session survived the change", err)
		}
	} else if !errors.Is(results[2], Unauthenticated) {
		t.Fatal("unexpected login error", results[2])
	}
}

// Interleaves password change, MCP authentication, list/create/revoke, member
// disable and login on shared users. Any deadlock (40P01) or timeout surfaces
// as a non-Fault error.
func TestIdentityLockOrderUnderMixedConcurrency(t *testing.T) {
	setupCtx := context.Background()
	f := newAccountFixture(t, "Mixed Org")
	s := f.svc
	created, err := s.CreateLocalMember(setupCtx, "member", f.admin.AccessToken, uuid.NewString(), LocalMemberRequest{"mixed-member"})
	if err != nil {
		t.Fatal(err)
	}
	memberPW := "member-password-01"
	if _, err = s.ActivateLocalMember(setupCtx, "activate", MemberActivationRequest{"mixed-member", created.ActivationCode, memberPW}); err != nil {
		t.Fatal(err)
	}
	member, err := s.Login(setupCtx, "member-login", LoginRequest{"mixed-member", memberPW, ""})
	if err != nil {
		t.Fatal(err)
	}
	memberMCP, err := s.CreateMCPCredential(setupCtx, "member-mcp", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Member", nil, 30})
	if err != nil {
		t.Fatal(err)
	}
	adminMCP, err := s.CreateMCPCredential(setupCtx, "admin-mcp", f.admin.AccessToken, uuid.NewString(), MCPCredentialRequest{"Admin", nil, 30})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	var mu sync.Mutex
	var failures []error
	run := func(fn func() error) func() {
		return func() {
			if e := fn(); !isFault(e) {
				mu.Lock()
				failures = append(failures, e)
				mu.Unlock()
			}
		}
	}
	ops := []func(){
		run(func() error {
			_, e := s.ChangePassword(ctx, "m-pw", member.AccessToken, PasswordChangeRequest{memberPW, "member-password-02"})
			return e
		}),
		run(func() error { _, e := s.BusinessMe(ctx, "m-mcp", memberMCP.Secret); return e }),
		run(func() error { _, e := s.BusinessMe(ctx, "m-browser", member.AccessToken); return e }),
		run(func() error { _, e := s.ListMCPCredentials(ctx, member.AccessToken, "", 50); return e }),
		run(func() error {
			_, e := s.CreateMCPCredential(ctx, "m-create", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Burst", nil, 7})
			return e
		}),
		run(func() error {
			_, e := s.RevokeMCPCredential(ctx, "m-revoke", member.AccessToken, memberMCP.Credential.ID, 1)
			return e
		}),
		run(func() error {
			_, e := s.UpdateLocalMember(ctx, "disable", f.admin.AccessToken, created.Member.UserID, 2, false)
			return e
		}),
		run(func() error {
			_, e := s.ChangePassword(ctx, "a-pw", f.admin.AccessToken, PasswordChangeRequest{f.pw, "admin-password-02"})
			return e
		}),
		run(func() error { _, e := s.BusinessMe(ctx, "a-mcp", adminMCP.Secret); return e }),
		run(func() error { _, e := s.Login(ctx, "m-login", LoginRequest{"mixed-member", memberPW, ""}); return e }),
		run(func() error { _, e := s.ListLocalMembers(ctx, f.admin.AccessToken, "", 50); return e }),
		run(func() error { _, e := s.StationSettings(ctx, member.AccessToken); return e }),
	}
	for round := 0; round < 2; round++ {
		var wg sync.WaitGroup
		for _, op := range ops {
			for range 2 {
				wg.Add(1)
				go func() { defer wg.Done(); op() }()
			}
		}
		wg.Wait()
	}
	if len(failures) > 0 {
		t.Fatalf("lock-order failures (deadlock/timeout): %v", failures)
	}
}

func TestStationSettingsGlobalSingletonAcrossOrganizations(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Org A")
	s := f.svc
	f.addLocalUser(t, "member-a", f.admin.OrganizationID, "member")
	member, err := s.Login(ctx, "member", LoginRequest{"member-a", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	orgB := f.addOrganization(t, "Org B")
	f.addLocalUser(t, "admin-b", orgB, "admin")
	adminB, err := s.Login(ctx, "admin-b", LoginRequest{"admin-b", f.pw, ""})
	if err != nil || adminB.OrganizationID != orgB {
		t.Fatal(err)
	}
	if adminB.StationName != "Org B 服务器" || f.admin.StationName != "Org A 服务器" || member.IdentityKind != "local_password" {
		t.Fatal("initial derived names", adminB.StationName, f.admin.StationName, member.IdentityKind)
	}
	got, err := s.StationSettings(ctx, member.AccessToken)
	if err != nil || got.Revision != 1 || got.DisplayName != "" || got.EffectiveName != "Org A 服务器" || got.CoreVersion != "test-core" || got.StationID != f.station {
		t.Fatal("member GET", got, err)
	}
	name := "  绿焰工作站  "
	if _, err = s.UpdateStationSettings(ctx, "member-put", member.AccessToken, 1, StationSettingsUpdate{&name}); !errors.Is(err, Denied) {
		t.Fatal("member renamed Station", err)
	}
	if _, err = s.UpdateStationSettings(ctx, "stale", f.admin.AccessToken, 2, StationSettingsUpdate{&name}); !errors.Is(err, Precondition) {
		t.Fatal("stale revision", err)
	}
	for _, bad := range []string{strings.Repeat("名", 65), "bad\x01name", "ba\u0085d"} {
		if _, err = s.UpdateStationSettings(ctx, "bad", f.admin.AccessToken, 1, StationSettingsUpdate{&bad}); !errors.Is(err, Invalid) {
			t.Fatal("invalid name accepted", bad, err)
		}
	}
	if _, err = s.UpdateStationSettings(ctx, "missing", f.admin.AccessToken, 1, StationSettingsUpdate{}); !errors.Is(err, Invalid) {
		t.Fatal("missing display_name accepted", err)
	}
	updated, err := s.UpdateStationSettings(ctx, "rename", f.admin.AccessToken, 1, StationSettingsUpdate{&name})
	if err != nil || updated.DisplayName != "绿焰工作站" || updated.EffectiveName != "绿焰工作站" || updated.Revision != 2 {
		t.Fatal("rename", updated, err)
	}
	for _, token := range []string{f.admin.AccessToken, adminB.AccessToken} {
		me, e := s.Me(ctx, "me", token)
		if e != nil || me.StationName != "绿焰工作站" || me.IdentityKind != "local_password" {
			t.Fatal("station_name not global", me.StationName, e)
		}
	}
	if bm, e := s.BusinessMe(ctx, "bm", member.AccessToken); e != nil || bm.StationName != "绿焰工作站" {
		t.Fatal("business station_name", e)
	}
	if v, e := s.StationSettings(ctx, adminB.AccessToken); e != nil || v.EffectiveName != "绿焰工作站" || v.Revision != 2 {
		t.Fatal("second organization view", v, e)
	}
	empty := ""
	cleared, err := s.UpdateStationSettings(ctx, "clear", adminB.AccessToken, 2, StationSettingsUpdate{&empty})
	if err != nil || cleared.Revision != 3 || cleared.EffectiveName != "Org B 服务器" {
		t.Fatal("clear", cleared, err)
	}
	if v, e := s.StationSettings(ctx, f.admin.AccessToken); e != nil || v.EffectiveName != "Org A 服务器" {
		t.Fatal("per-organization fallback", v, e)
	}
	s.StationName = "Env Station"
	if v, e := s.StationSettings(ctx, adminB.AccessToken); e != nil || v.EffectiveName != "Env Station" {
		t.Fatal("STATION_NAME fallback", v, e)
	}
	if me, e := s.Me(ctx, "env", f.admin.AccessToken); e != nil || me.StationName != "Env Station" {
		t.Fatal("identity STATION_NAME fallback", e)
	}
	if f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='station.settings.update' AND organization_id=$1`, f.admin.OrganizationID) != 1 ||
		f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='station.settings.update' AND organization_id=$1`, orgB) != 1 {
		t.Fatal("settings audit attribution")
	}
	mcp, err := s.CreateMCPCredential(ctx, "mcp", f.admin.AccessToken, uuid.NewString(), MCPCredentialRequest{"Generic", nil, 30})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.StationSettings(ctx, mcp.Secret); !errors.Is(err, Denied) {
		t.Fatal("self_mcp read settings", err)
	}
	federated := f.addFederatedSession(t, f.admin.OrganizationID)
	if _, err = s.StationSettings(ctx, federated); err != nil {
		t.Fatal("federated member GET", err)
	}
	if _, err = s.UpdateStationSettings(ctx, "fed", federated, 3, StationSettingsUpdate{&name}); !errors.Is(err, Denied) {
		t.Fatal("federated rename", err)
	}
	// Two admins racing on the same revision: exactly one wins.
	var wg sync.WaitGroup
	results := make([]error, 2)
	for i, token := range []string{f.admin.AccessToken, adminB.AccessToken} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := "Race " + string(rune('A'+i))
			_, results[i] = s.UpdateStationSettings(ctx, "race", token, 3, StationSettingsUpdate{&n})
		}()
	}
	wg.Wait()
	if (results[0] == nil) == (results[1] == nil) || !(errors.Is(results[0], Precondition) || errors.Is(results[1], Precondition)) {
		t.Fatal("same-revision race", results)
	}
	if f.count(t, `SELECT revision FROM station.configuration WHERE singleton`) != 4 || f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='station.settings.update'`) != 3 {
		t.Fatal("losing request changed revision or audit")
	}
}

func TestGenericMCPCredentialProbeDeleteAndLastUsed(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Cred Org")
	s := f.svc
	f.addLocalUser(t, "cred-member", f.admin.OrganizationID, "member")
	member, err := s.Login(ctx, "member", LoginRequest{"cred-member", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	key := uuid.NewString()
	first, err := s.CreateMCPCredential(ctx, "create", member.AccessToken, key, MCPCredentialRequest{"Generic", nil, 180})
	if err != nil || !first.Created || first.Credential.ClientID != "mcp" || len(first.Secret) != 43 || first.Credential.TokenPrefix != TokenDisplayPrefix(first.Secret) {
		t.Fatal("generic create", first.Credential, err)
	}
	explicit := "mcp"
	replay, err := s.CreateMCPCredential(ctx, "replay", member.AccessToken, key, MCPCredentialRequest{"Generic", &explicit, 180})
	if err != nil || replay.Created || replay.Secret != "" || replay.Credential.ID != first.Credential.ID {
		t.Fatal("omitted vs explicit mcp replay", err)
	}
	empty, unknown := "", "cursor"
	for _, client := range []*string{&empty, &unknown} {
		if _, err = s.CreateMCPCredential(ctx, "bad", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Bad", client, 30}); !errors.Is(err, Invalid) {
			t.Fatal("bad client accepted", *client, err)
		}
	}
	if _, err = s.CreateMCPCredential(ctx, "conflict", member.AccessToken, key, MCPCredentialRequest{"Generic", nil, 365}); !errors.Is(err, Conflict) {
		t.Fatal("different ttl replay", err)
	}
	probe, err := s.ProbeMCPCredential(ctx, member.AccessToken, first.Credential.ID)
	if err != nil || !probe.OK || probe.Status != "active" || probe.CredentialID != first.Credential.ID || !probe.ExpiresAt.Equal(first.Credential.ExpiresAt) {
		t.Fatal("probe", probe, err)
	}
	lastUsed := func() *time.Time {
		var v *time.Time
		if e := f.pool.QueryRow(ctx, `SELECT last_used_at FROM station.self_mcp_credentials WHERE credential_id=$1`, first.Credential.ID).Scan(&v); e != nil {
			t.Fatal(e)
		}
		return v
	}
	if lastUsed() != nil {
		t.Fatal("probe wrote last_used_at")
	}
	if _, err = s.BusinessMe(ctx, "use", member.AccessToken); err != nil || lastUsed() != nil {
		t.Fatal("browser BusinessMe wrote last_used_at", err)
	}
	if _, err = s.BusinessMe(ctx, "use", first.Secret); err != nil {
		t.Fatal(err)
	}
	firstUse := lastUsed()
	if firstUse == nil {
		t.Fatal("real use not recorded")
	}
	if _, err = s.BusinessMe(ctx, "use-again", first.Secret); err != nil || !lastUsed().Equal(*firstUse) {
		t.Fatal("60 second throttle violated", err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, first.Credential.ID); err != nil || !lastUsed().Equal(*firstUse) {
		t.Fatal("probe changed last_used_at", err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.self_mcp_credentials SET last_used_at=now()-interval '61 seconds' WHERE credential_id=$1`, first.Credential.ID); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Add(1)
		go func() { defer wg.Done(); _, _ = s.BusinessMe(ctx, "window", first.Secret) }()
	}
	wg.Wait()
	if v := lastUsed(); v == nil || time.Since(*v) > 30*time.Second {
		t.Fatal("window update missing", v)
	}
	page, err := s.ListMCPCredentials(ctx, member.AccessToken, "", 50)
	if err != nil || len(page.Items) != 1 || page.Items[0].Revision != 1 || page.Items[0].LastUsedAt == nil || page.Items[0].DeletedAt != nil {
		t.Fatal("list metadata (revision must not move with last_used_at)", page.Items, err)
	}
	if _, err = s.ProbeMCPCredential(ctx, f.admin.AccessToken, first.Credential.ID); !errors.Is(err, Denied) {
		t.Fatal("foreign probe", err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, uuid.Must(uuid.NewV7()).String()); !errors.Is(err, Denied) {
		t.Fatal("unknown probe", err)
	}
	if _, err = s.ProbeMCPCredential(ctx, first.Secret, first.Credential.ID); !errors.Is(err, Denied) {
		t.Fatal("probe via self_mcp", err)
	}
	if _, err = s.DeleteMCPCredential(ctx, "foreign", f.admin.AccessToken, first.Credential.ID, 1); !errors.Is(err, Denied) {
		t.Fatal("foreign delete", err)
	}
	if _, err = s.DeleteMCPCredential(ctx, "stale", member.AccessToken, first.Credential.ID, 2); !errors.Is(err, Conflict) {
		t.Fatal("stale delete", err)
	}
	deleted, err := s.DeleteMCPCredential(ctx, "delete", member.AccessToken, first.Credential.ID, 1)
	if err != nil || !deleted.Deleted || deleted.CredentialID != first.Credential.ID {
		t.Fatal("delete", err)
	}
	if _, err = s.BusinessMe(ctx, "after-delete", first.Secret); !errors.Is(err, Revoked) {
		t.Fatal("deleted credential authenticated", err)
	}
	for _, rev := range []int64{1, 99} {
		if v, e := s.DeleteMCPCredential(ctx, "retry", member.AccessToken, first.Credential.ID, rev); e != nil || !v.Deleted {
			t.Fatal("idempotent delete", rev, e)
		}
	}
	if f.count(t, `SELECT revision FROM station.self_mcp_credentials WHERE credential_id=$1 AND deleted_at IS NOT NULL`, first.Credential.ID) != 2 ||
		f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.self_mcp.delete' AND session_id=$1`, first.Credential.ID) != 1 {
		t.Fatal("tombstone revision/audit changed on retry")
	}
	if _, err = s.DeleteMCPCredential(ctx, "foreign-tombstone", f.admin.AccessToken, first.Credential.ID, 2); !errors.Is(err, Denied) {
		t.Fatal("foreign tombstone delete", err)
	}
	if _, err = s.RevokeMCPCredential(ctx, "revoke-deleted", member.AccessToken, first.Credential.ID, 2); !errors.Is(err, Conflict) {
		t.Fatal("revoke deleted", err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, first.Credential.ID); !errors.Is(err, Conflict) {
		t.Fatal("probe deleted", err)
	}
	if page, err = s.ListMCPCredentials(ctx, member.AccessToken, "", 50); err != nil || len(page.Items) != 0 {
		t.Fatal("tombstone listed", err)
	}
	tomb, err := s.CreateMCPCredential(ctx, "replay-deleted", member.AccessToken, key, MCPCredentialRequest{"Generic", nil, 180})
	if err != nil || tomb.Created || tomb.Secret != "" || tomb.Credential.DeletedAt == nil {
		t.Fatal("tombstone replay must not resurrect", err)
	}
	// Revoked (not deleted) credential: probe 409; delete keeps the original revoked_at.
	second, err := s.CreateMCPCredential(ctx, "second", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Second", nil, 7})
	if err != nil {
		t.Fatal(err)
	}
	revoked, err := s.RevokeMCPCredential(ctx, "revoke", member.AccessToken, second.Credential.ID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, second.Credential.ID); !errors.Is(err, Conflict) {
		t.Fatal("probe revoked", err)
	}
	if _, err = s.DeleteMCPCredential(ctx, "delete-revoked", member.AccessToken, second.Credential.ID, revoked.Revision); err != nil {
		t.Fatal(err)
	}
	var revokedAt time.Time
	if err = f.pool.QueryRow(ctx, `SELECT revoked_at FROM station.sessions WHERE session_id=$1`, second.Credential.ID).Scan(&revokedAt); err != nil || !revokedAt.Equal(revoked.RevokedAt.Truncate(time.Microsecond)) {
		t.Fatal("delete overwrote revoked_at", revokedAt, revoked.RevokedAt, err)
	}
	// Expired credential probe is a conflict for the owner.
	third, err := s.CreateMCPCredential(ctx, "third", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Third", nil, 7})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.sessions SET issued_at=now()-interval '2 hours',expires_at=now()-interval '1 second' WHERE session_id=$1`, third.Credential.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.self_mcp_credentials SET created_at=now()-interval '2 hours' WHERE credential_id=$1`, third.Credential.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, third.Credential.ID); !errors.Is(err, Conflict) {
		t.Fatal("probe expired", err)
	}
	// Locked owner: the native session itself is refused with 423.
	if _, err = f.pool.Exec(ctx, `UPDATE station.users SET locked_until=now()+interval '15 minutes' WHERE username='cred-member'`); err != nil {
		t.Fatal(err)
	}
	if _, err = s.ProbeMCPCredential(ctx, member.AccessToken, third.Credential.ID); !errors.Is(err, Locked) {
		t.Fatal("probe while locked", err)
	}
}

func TestMCPCredentialQuotaCountsTombstones(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Quota Org")
	s := f.svc
	type live struct {
		id  string
		rev int64
	}
	var active []live
	create := func() error {
		v, e := s.CreateMCPCredential(ctx, "quota", f.admin.AccessToken, uuid.NewString(), MCPCredentialRequest{"Quota", nil, 7})
		if e == nil {
			active = append(active, live{v.Credential.ID, v.Credential.Revision})
		}
		return e
	}
	for i := 0; i < maxActiveMCPCredentials; i++ {
		if err := create(); err != nil {
			t.Fatal("active quota", i, err)
		}
	}
	if err := create(); !errors.Is(err, ErrCredentialLimit) {
		t.Fatal("21st active credential", err)
	}
	issued := maxActiveMCPCredentials
	for issued < maxDailyMCPCredentials {
		victim := active[0]
		active = active[1:]
		if _, err := s.DeleteMCPCredential(ctx, "free", f.admin.AccessToken, victim.id, victim.rev); err != nil {
			t.Fatal(err)
		}
		if err := create(); err != nil {
			t.Fatal("issue", issued+1, err)
		}
		issued++
	}
	for _, v := range active {
		if _, err := s.DeleteMCPCredential(ctx, "free-all", f.admin.AccessToken, v.id, v.rev); err != nil {
			t.Fatal(err)
		}
	}
	if err := create(); !errors.Is(err, ErrCredentialLimit) {
		t.Fatal("51st issuance in 24h after deleting everything", err)
	}
}

func TestMCPCredentialSecretRevealCiphertextWipeAndMissingKeyFallback(t *testing.T) {
	ctx := context.Background()
	f := newAccountFixture(t, "Cipher Org")
	s := f.svc
	f.addLocalUser(t, "copy-member", f.admin.OrganizationID, "member")
	member, err := s.Login(ctx, "member", LoginRequest{"copy-member", f.pw, ""})
	if err != nil {
		t.Fatal(err)
	}
	key1 := uuid.NewString()
	k1, err := s.CreateMCPCredential(ctx, "c1", member.AccessToken, key1, MCPCredentialRequest{"Copyable 1", nil, 90})
	if err != nil || !k1.Created || !k1.Credential.CanCopy {
		t.Fatal("create copyable", err)
	}
	var cipherLen int
	var keyID string
	if err = f.pool.QueryRow(ctx, `SELECT octet_length(secret_ciphertext),secret_key_id FROM station.self_mcp_credentials WHERE credential_id=$1`, k1.Credential.ID).Scan(&cipherLen, &keyID); err != nil || cipherLen != 71 || keyID != "v1" {
		t.Fatalf("ciphertext metadata: len=%d key=%q err=%v", cipherLen, keyID, err)
	}
	// Owner reveal returns exact secret without touching last_used_at or revision, and writes reveal audit.
	revealed, err := s.RevealMCPCredentialSecret(ctx, "rev-1", member.AccessToken, k1.Credential.ID)
	if err != nil || revealed.CredentialID != k1.Credential.ID || revealed.Secret != k1.Secret {
		t.Fatal("reveal mismatch", revealed, err)
	}
	page, err := s.ListMCPCredentials(ctx, member.AccessToken, "", 50)
	if err != nil || len(page.Items) != 1 || !page.Items[0].CanCopy || page.Items[0].LastUsedAt != nil || page.Items[0].Revision != 1 {
		t.Fatal("reveal mutated metadata", page.Items, err)
	}
	if f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.self_mcp.reveal' AND outcome='succeeded' AND session_id=$1`, k1.Credential.ID) != 1 {
		t.Fatal("missing reveal audit")
	}
	// Admin cannot reveal member's secret (403, zero new audit); self_mcp cannot reveal (403).
	if _, err = s.RevealMCPCredentialSecret(ctx, "admin-spy", f.admin.AccessToken, k1.Credential.ID); !errors.Is(err, Denied) {
		t.Fatal("admin revealed member secret", err)
	}
	if _, err = s.RevealMCPCredentialSecret(ctx, "mcp-spy", k1.Secret, k1.Credential.ID); !errors.Is(err, Denied) {
		t.Fatal("self_mcp revealed secret", err)
	}
	if f.count(t, `SELECT count(*) FROM station.audit_events WHERE action='identity.self_mcp.reveal' AND session_id=$1`, k1.Credential.ID) != 1 {
		t.Fatal("denied reveal wrote audit")
	}
	// Unconfigured master key: existing ledger replay still returns 200, BusinessMe still authenticates, new issue & reveal return 503.
	noKeySvc, err := New(f.pool, f.station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	replay, err := noKeySvc.CreateMCPCredential(ctx, "replay-nokey", member.AccessToken, key1, MCPCredentialRequest{"Copyable 1", nil, 90})
	if err != nil || replay.Created || replay.Secret != "" || replay.Credential.ID != k1.Credential.ID {
		t.Fatal("replay failed without master key", err)
	}
	if _, err = noKeySvc.CreateMCPCredential(ctx, "conflict-nokey", member.AccessToken, key1, MCPCredentialRequest{"Different", nil, 90}); !errors.Is(err, Conflict) {
		t.Fatal("conflict replay must precede missing key check", err)
	}
	if _, err = noKeySvc.CreateMCPCredential(ctx, "new-nokey", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"New", nil, 90}); !errors.Is(err, ErrMCPCredentialCipherUnavailable) {
		t.Fatal("new issuance without master key must fail closed", err)
	}
	if _, err = noKeySvc.RevealMCPCredentialSecret(ctx, "reveal-nokey", member.AccessToken, k1.Credential.ID); !errors.Is(err, ErrMCPCredentialCipherUnavailable) {
		t.Fatal("reveal without master key must return unavailable", err)
	}
	if _, err = noKeySvc.BusinessMe(ctx, "auth-nokey", k1.Secret); err != nil {
		t.Fatal("SHA-256 BusinessMe broken by missing master key", err)
	}
	// Cross-row AAD swap must fail closed with 503 while leaving SHA-256 auth intact.
	k2, err := s.CreateMCPCredential(ctx, "c2", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Copyable 2", nil, 90})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.self_mcp_credentials SET secret_ciphertext=(SELECT secret_ciphertext FROM station.self_mcp_credentials WHERE credential_id=$2) WHERE credential_id=$1`, k2.Credential.ID, k1.Credential.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RevealMCPCredentialSecret(ctx, "aad-swap", member.AccessToken, k2.Credential.ID); !errors.Is(err, ErrMCPCredentialCipherUnavailable) {
		t.Fatal("cross-row AAD transplant accepted", err)
	}
	if _, err = s.BusinessMe(ctx, "k2-auth", k2.Secret); err != nil {
		t.Fatal("AAD failure broke token_hash auth", err)
	}
	// Legacy pre-0039 active row (NULL ciphertext): listed with can_copy=false, reveal returns 409.
	k3, err := s.CreateMCPCredential(ctx, "c3", member.AccessToken, uuid.NewString(), MCPCredentialRequest{"Legacy Active", nil, 90})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `UPDATE station.self_mcp_credentials SET secret_ciphertext=NULL,secret_key_id='' WHERE credential_id=$1`, k3.Credential.ID); err != nil {
		t.Fatal(err)
	}
	if _, err = s.RevealMCPCredentialSecret(ctx, "legacy-reveal", member.AccessToken, k3.Credential.ID); !errors.Is(err, Conflict) {
		t.Fatal("legacy hash-only reveal must return Conflict", err)
	}
	// Revoke k1 and delete k2: both wipe secret_ciphertext and secret_key_id, and active-only pagination with limit=1 sees only k3 (can_copy=false).
	if _, err = s.RevokeMCPCredential(ctx, "rev-k1", member.AccessToken, k1.Credential.ID, 1); err != nil {
		t.Fatal(err)
	}
	if _, err = s.DeleteMCPCredential(ctx, "del-k2", member.AccessToken, k2.Credential.ID, 1); err != nil {
		t.Fatal(err)
	}
	if f.count(t, `SELECT count(*) FROM station.self_mcp_credentials WHERE credential_id IN ($1,$2) AND (secret_ciphertext IS NOT NULL OR secret_key_id<>'')`, k1.Credential.ID, k2.Credential.ID) != 0 {
		t.Fatal("revoke or delete left ciphertext behind")
	}
	if _, err = s.RevealMCPCredentialSecret(ctx, "revoked-reveal", member.AccessToken, k1.Credential.ID); !errors.Is(err, Conflict) {
		t.Fatal("revoked reveal must return Conflict", err)
	}
	p1, err := s.ListMCPCredentials(ctx, member.AccessToken, "", 1)
	if err != nil || len(p1.Items) != 1 || p1.Items[0].ID != k3.Credential.ID || p1.Items[0].CanCopy || p1.Next != "" {
		t.Fatalf("limit=1 active pagination failed: %+v err=%v", p1, err)
	}
}
