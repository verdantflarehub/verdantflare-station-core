package identity

import (
	"context"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type directoryFunc func(context.Context, DirectoryQuery) (DirectoryMember, error)

func (f directoryFunc) LookupMember(ctx context.Context, q DirectoryQuery) (DirectoryMember, error) {
	return f(ctx, q)
}

func TestBusinessDirectoryRequiresExactCurrentBinding(t *testing.T) {
	r := BusinessMemberRequest{"center", "subject-a", "organization-a", "revision-a"}
	s := &BusinessService{identity: &Service{StationID: "station-a"}, providers: map[string]BusinessDirectory{}}
	if err := s.checkDirectory(t.Context(), "local-a", r); !errors.Is(err, ProviderUnavailable) {
		t.Fatal("missing provider did not fail closed")
	}
	mutations := []func(*DirectoryMember){
		func(m *DirectoryMember) { m.Active = false },
		func(m *DirectoryMember) { m.StationID = "station-b" },
		func(m *DirectoryMember) { m.LocalOrganizationID = "local-b" },
		func(m *DirectoryMember) { m.SubjectRef = "subject-b" },
		func(m *DirectoryMember) { m.ExternalOrganizationRef = "organization-b" },
		func(m *DirectoryMember) { m.Revision = "revision-b" },
	}
	for _, mutate := range mutations {
		s.providers["center"] = directoryFunc(func(_ context.Context, q DirectoryQuery) (DirectoryMember, error) {
			m := DirectoryMember{q, true}
			mutate(&m)
			return m, nil
		})
		if err := s.checkDirectory(t.Context(), "local-a", r); !errors.Is(err, Denied) {
			t.Fatal("provider response with changed binding accepted")
		}
	}
	var calls int
	s.providers["center"] = directoryFunc(func(_ context.Context, q DirectoryQuery) (DirectoryMember, error) {
		calls++
		return DirectoryMember{q, calls == 1}, nil
	})
	if s.checkDirectory(t.Context(), "local-a", r) != nil || !errors.Is(s.checkDirectory(t.Context(), "local-a", r), Denied) || calls != 2 {
		t.Fatal("revoked provider fact was cached as an allow")
	}
	s.providers["center"] = directoryFunc(func(ctx context.Context, q DirectoryQuery) (DirectoryMember, error) {
		return DirectoryMember{q, true}, ctx.Err()
	})
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	if !errors.Is(s.checkDirectory(canceled, "local-a", r), ProviderUnavailable) {
		t.Fatal("canceled lookup accepted")
	}
}

func TestFederatedPasswordIdentityCannotBeUsed(t *testing.T) {
	hash := "present-but-not-a-password"
	for _, kind := range []string{"federated", "", "admin", "local_password "} {
		if passwordIdentity(kind, &hash) || passwordIdentity(kind, nil) {
			t.Fatal("non-password identity accepted")
		}
	}
	if passwordIdentity("local_password", nil) || !passwordIdentity("local_password", &hash) {
		t.Fatal("password identity kind was not enforced")
	}
}

// This is a database integration test, not a desktop acceptance fixture. It
// must run against a disposable 5090 dev test database with required-DB mode.
func TestBusinessMemberTransactionsAndAdministratorIsolation(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	identity, err := New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := identity.Bootstrap(ctx, "business-bootstrap", BootstrapRequest{"fixture", "fixture-password", "fixture-org"})
	if err != nil {
		t.Fatal(err)
	}
	var directoryCalls atomic.Int64
	directory := directoryFunc(func(_ context.Context, q DirectoryQuery) (DirectoryMember, error) {
		directoryCalls.Add(1)
		return DirectoryMember{q, true}, nil
	})
	business, err := NewBusinessService(identity, map[string]BusinessDirectory{"center": directory})
	if err != nil {
		t.Fatal(err)
	}
	r := BusinessMemberRequest{"center", "subject-fixture", "external-fixture-org", "revision-1"}
	if _, err = business.ProvisionMember(ctx, "no-auth", strings.Repeat("x", 43), "no-auth", r); !errors.Is(err, Denied) || directoryCalls.Load() != 0 {
		t.Fatal("unauthorized request reached the external directory")
	}
	operator := strings.Repeat("m", 64)
	if _, err = identity.BindMCPToken(ctx, "operator-fixture", operator, admin.UserID, admin.OrganizationID, time.Now().UTC().Add(time.Hour).Truncate(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err = business.ProvisionMember(ctx, "mcp-admin-refused", operator, "no-mcp", r); !errors.Is(err, Denied) || directoryCalls.Load() != 0 {
		t.Fatal("operator MCP token became an administrator browser session")
	}

	var wg sync.WaitGroup
	results := make(chan BusinessMember, 2)
	errorsOut := make(chan error, 2)
	for range 2 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			member, e := business.ProvisionMember(ctx, "provision-fixture", admin.AccessToken, "provision-1", r)
			results <- member
			errorsOut <- e
		}()
	}
	wg.Wait()
	a, b := <-results, <-results
	if e1, e2 := <-errorsOut, <-errorsOut; e1 != nil || e2 != nil || a != b || a.Role != "member" || a.UserID == admin.UserID {
		t.Fatal("concurrent provisioning did not converge", e1, e2)
	}
	changed := r
	changed.ExternalSubjectRef = "different-subject"
	if _, err = business.ProvisionMember(ctx, "payload-conflict", admin.AccessToken, "provision-1", changed); !errors.Is(err, Conflict) {
		t.Fatal("idempotency key accepted a changed subject")
	}
	var hash *string
	var kind, username string
	if err = pool.QueryRow(ctx, "SELECT password_hash,identity_kind,username FROM station.users WHERE user_id=$1", a.UserID).Scan(&hash, &kind, &username); err != nil || hash != nil || kind != "federated" {
		t.Fatal("business member received local credentials", err)
	}
	if _, err = identity.Login(ctx, "federated-login", LoginRequest{username, "fixture-password", admin.OrganizationID}); !errors.Is(err, Unauthenticated) {
		t.Fatal("federated password login accepted or failed nullable scan", err)
	}
	if _, err = identity.Me(ctx, "old-admin", admin.AccessToken); err != nil {
		t.Fatal("business provisioning changed old administrator session", err)
	}
	var effects int
	if err = identity.WithMember(ctx, a.UserID, a.OrganizationID, func(context.Context) error { effects++; return nil }); err != nil || effects != 1 {
		t.Fatal("ordinary member delegation failed", err)
	}
	if err = identity.WithManager(ctx, a.UserID, a.OrganizationID, func(context.Context) error { effects++; return nil }); !errors.Is(err, Denied) || effects != 1 {
		t.Fatal("ordinary member entered manager delegation", err)
	}
	memberToken, memberHash, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version)
 VALUES($1,$2,$3,$4,now(),now()+interval '1 hour',0)`, uuid.Must(uuid.NewV7()).String(), a.UserID, a.OrganizationID, memberHash); err != nil {
		t.Fatal(err)
	}
	if _, err = identity.Me(ctx, "member-admin-refused", memberToken); !errors.Is(err, Denied) {
		t.Fatal("ordinary member session entered old administrator identity route", err)
	}
	beforeLookup := directoryCalls.Load()
	if _, err = business.ProvisionMember(ctx, "member-provision-refused", memberToken, "member-provision-refused", r); !errors.Is(err, Denied) || directoryCalls.Load() != beforeLookup {
		t.Fatal("ordinary member administration reached provider", err)
	}

	mapRequest := ExternalMappingRequest{r, a.UserID}
	mapping, err := business.CreateMapping(ctx, "mapping-create", admin.AccessToken, "mapping-1", mapRequest)
	if err != nil || !mapping.Active {
		t.Fatal("mapping failed", err)
	}
	// These are synthetic integration fixtures, never real acceptance identities.
	otherOrg := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, "INSERT INTO station.organizations(organization_id,name) VALUES($1,'second-fixture-org')", otherOrg); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, "INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'admin')", admin.UserID, otherOrg); err != nil {
		t.Fatal(err)
	}
	otherAdmin, err := identity.Login(ctx, "other-org-login", LoginRequest{"fixture", "fixture-password", otherOrg})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = business.CreateMapping(ctx, "cross-org-create", otherAdmin.AccessToken, "cross-org-create", mapRequest); !errors.Is(err, BusinessNotFound) {
		t.Fatal("other organization mapped a foreign member", err)
	}
	if _, err = business.RevokeMapping(ctx, "cross-org-revoke", otherAdmin.AccessToken, "cross-org-revoke", RevokeMappingRequest{mapping.MappingID, 1, "security"}); !errors.Is(err, BusinessNotFound) {
		t.Fatal("other organization revoked a foreign mapping", err)
	}
	if _, err = business.DisableMember(ctx, "cross-org-disable", otherAdmin.AccessToken, "cross-org-disable", DisableBusinessMemberRequest{a.UserID, "security"}); !errors.Is(err, BusinessNotFound) {
		t.Fatal("other organization disabled a foreign member", err)
	}
	if page, e := business.ListMappings(ctx, otherAdmin.AccessToken, "", 20); e != nil || len(page.Items) != 0 || page.NextCursor != nil {
		t.Fatal("mapping listing exposed another organization's records", e)
	}
	if _, e := business.ListMappings(ctx, memberToken, "", 20); !errors.Is(e, Denied) {
		t.Fatal("ordinary member enumerated management mappings", e)
	}
	if _, e := business.ListMappings(ctx, operator, "", 20); !errors.Is(e, Denied) {
		t.Fatal("operator MCP credential enumerated management mappings", e)
	}
	if repeated, e := business.CreateMapping(ctx, "mapping-retry", admin.AccessToken, "mapping-1", mapRequest); e != nil || repeated != mapping {
		t.Fatal("mapping retry changed its identity", e)
	}
	if _, err = business.CreateMapping(ctx, "mapping-duplicate", admin.AccessToken, "mapping-other-key", mapRequest); !errors.Is(err, MappingExists) {
		t.Fatal("duplicate active mapping accepted", err)
	}
	wrongSubject := mapRequest
	wrongSubject.ExternalSubjectRef = "other-subject"
	if _, err = business.CreateMapping(ctx, "mapping-wrong-subject", admin.AccessToken, "mapping-wrong-subject", wrongSubject); !errors.Is(err, MappingInvalid) {
		t.Fatal("mapping changed the provisioned subject", err)
	}
	if _, err = business.RevokeMapping(ctx, "mapping-stale", admin.AccessToken, "mapping-stale", RevokeMappingRequest{mapping.MappingID, 2, "security"}); !errors.Is(err, Precondition) {
		t.Fatal("stale mapping revision accepted")
	}
	revoke := RevokeMappingRequest{mapping.MappingID, 1, "user_request"}
	revoked, err := business.RevokeMapping(ctx, "mapping-revoke", admin.AccessToken, "mapping-revoke", revoke)
	if err != nil || revoked.Active || revoked.MappingEpoch != 2 || revoked.Revision != 2 {
		t.Fatal("mapping revocation did not advance epoch", err)
	}
	if repeated, e := business.RevokeMapping(ctx, "mapping-revoke-retry", admin.AccessToken, "mapping-revoke", revoke); e != nil || repeated != revoked {
		t.Fatal("revocation replay was not idempotent", e)
	}
	if _, err = business.CreateMapping(ctx, "mapping-old-replay", admin.AccessToken, "mapping-1", mapRequest); !errors.Is(err, Conflict) {
		t.Fatal("old create replay resurrected revoked mapping")
	}
	replacement, err := business.CreateMapping(ctx, "mapping-replacement", admin.AccessToken, "mapping-2", mapRequest)
	if err != nil || replacement.MappingID == mapping.MappingID || !replacement.Active {
		t.Fatal("reassociation did not create a distinct mapping", err)
	}
	page, err := business.ListMappings(ctx, admin.AccessToken, "", 1)
	if err != nil || len(page.Items) != 1 || page.NextCursor == nil || page.Items[0].MappingID != mapping.MappingID || page.Items[0].Active || page.Items[0].Revision != 2 {
		t.Fatal("revoked mapping summary or bounded pagination incorrect", err)
	}
	page, err = business.ListMappings(ctx, admin.AccessToken, *page.NextCursor, 1)
	if err != nil || len(page.Items) != 1 || page.NextCursor != nil || page.Items[0].MappingID != replacement.MappingID || !page.Items[0].Active {
		t.Fatal("mapping pagination skipped or duplicated a record", err)
	}
	if _, err = business.DisableMember(ctx, "member-disable", admin.AccessToken, "member-disable", DisableBusinessMemberRequest{a.UserID, "membership_changed"}); err != nil {
		t.Fatal(err)
	}
	if _, err = business.ProvisionMember(ctx, "disabled-replay", admin.AccessToken, "provision-1", r); !errors.Is(err, Denied) {
		t.Fatal("provision replay revived disabled membership", err)
	}
	var active bool
	var epoch int64
	if err = pool.QueryRow(ctx, "SELECT active,mapping_epoch FROM station.external_identity_mappings WHERE mapping_id=$1", replacement.MappingID).Scan(&active, &epoch); err != nil || active || epoch != 2 {
		t.Fatal("member disable did not revoke active mappings", err)
	}
	var events int
	if err = pool.QueryRow(ctx, "SELECT count(*) FROM station.identity_mapping_invalidations").Scan(&events); err != nil || events != 2 {
		t.Fatal("mapping invalidations were lost or duplicated", err)
	}
	if err = pool.QueryRow(ctx, `SELECT count(*) FROM station.audit_events
 WHERE identity_target_kind='external_mapping' AND before_identity_revision=1 AND after_identity_revision=2
 AND identity_target_id IN ($1,$2)`, mapping.MappingID, replacement.MappingID).Scan(&events); err != nil || events != 2 {
		t.Fatal("revocation audit lost exact targets or revision transitions", err)
	}
	if err = identity.WithMember(ctx, a.UserID, a.OrganizationID, func(context.Context) error { effects++; return nil }); !errors.Is(err, Denied) || effects != 1 {
		t.Fatal("disabled member still executed a delegated effect", err)
	}
	if _, err = pool.Exec(ctx, "UPDATE station.users SET provider_subject_ref='tampered' WHERE user_id=$1", a.UserID); err == nil {
		t.Fatal("immutable identity was rewritten")
	}
	if _, err = pool.Exec(ctx, "UPDATE station.memberships SET role='admin' WHERE user_id=$1", a.UserID); err == nil {
		t.Fatal("federated identity was promoted to administrator")
	}
	if _, err = pool.Exec(ctx, "UPDATE station.external_identity_mappings SET active=true,revoked_at=NULL WHERE mapping_id=$1", mapping.MappingID); err == nil {
		t.Fatal("revoked mapping was reactivated")
	}
	if _, err = identity.Refresh(ctx, "old-admin-refresh", admin.AccessToken); err != nil {
		t.Fatal("business migration broke administrator refresh", err)
	}
}
