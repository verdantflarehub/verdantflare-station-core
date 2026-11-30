package desktopoauth

import (
	"context"
	"crypto/sha256"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type revocationFixture struct {
	pool                                *pgxpool.Pool
	service                             *RevocationService
	station, user, org, mapping, client string
}

func revocationID() string { return uuid.Must(uuid.NewV7()).String() }

// SQL identities and indexed credentials here are explicit service fixtures.
// They are not a production issuer, provider proof or desktop acceptance.
func newRevocationFixture(t *testing.T) revocationFixture {
	t.Helper()
	p := testdb.New(t)
	f := revocationFixture{pool: p, station: revocationID(), user: revocationID(), org: revocationID(), mapping: revocationID()}
	ctx := t.Context()
	if err := migrations.Apply(ctx, p, f.station); err != nil {
		t.Fatal(err)
	}
	var err error
	f.service, err = NewRevocationService(p, f.station)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash,identity_kind,provider_ref,provider_subject_ref)
 VALUES($1,'member-fixture',NULL,'federated','fixture-provider','fixture-subject')`, f.user); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO station.organizations(organization_id,name) VALUES($1,'fixture')`, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, f.user, f.org); err != nil {
		t.Fatal(err)
	}
	if _, err = p.Exec(ctx, `INSERT INTO station.external_identity_mappings(mapping_id,station_id,provider_ref,external_subject_ref,
 external_organization_ref,directory_revision,local_user_id,local_organization_id)
 VALUES($1,$2,'fixture-provider','fixture-subject','fixture-external-org','1',$3,$4)`, f.mapping, f.station, f.user, f.org); err != nil {
		t.Fatal(err)
	}
	r, _ := NewRegistrationService(p, f.station)
	client, err := r.Register(ctx, strings.Repeat("a", 64), registrationJSON(t))
	if err != nil {
		t.Fatal(err)
	}
	f.client = client.ClientID
	return f
}

func (f revocationFixture) grant(t *testing.T, connection string, epoch int64, state string) string {
	t.Helper()
	ctx := t.Context()
	tx, err := f.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	if _, err = LockCredentialConnection(ctx, tx, f.station, connection); err != nil {
		t.Fatal(err)
	}
	id := revocationID()
	digest := sha256.Sum256([]byte(id))
	_, err = tx.Exec(ctx, `INSERT INTO station.desktop_credentials(credential_id,token_hash,station_id,connection_id,organization_id,
 subject_id,mapping_id,mapping_epoch,client_id,device_id,host_product_id,scope_id,resource,connection_revision,
 authorization_epoch,user_revocation_version,issued_at,expires_at,state)
 VALUES($1,$2,$3,$4,$5,$6,$7,1,$8,'device-fixture','workbuddy','workbuddy-b01-v1',
 'https://studio.example.invalid/mcp/desktop/'||($4::uuid)::text,1,$9,0,clock_timestamp(),clock_timestamp()+interval '1 hour',$10)`,
		id, digest[:], f.station, connection, f.org, f.user, f.mapping, f.client, epoch, state)
	if err != nil {
		t.Fatal(err)
	}
	if err = tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	return id
}
func (f revocationFixture) state(t *testing.T, id string) string {
	t.Helper()
	var state string
	if err := f.pool.QueryRow(t.Context(), `SELECT state FROM station.desktop_credentials WHERE credential_id=$1`, id).Scan(&state); err != nil {
		t.Fatal(err)
	}
	return state
}
func (f revocationFixture) floor(t *testing.T, connection string) int64 {
	t.Helper()
	var floor int64
	if err := f.pool.QueryRow(t.Context(), `SELECT revoked_through_epoch FROM station.desktop_credential_epochs WHERE station_id=$1 AND connection_id=$2`, f.station, connection).Scan(&floor); err != nil {
		t.Fatal(err)
	}
	return floor
}

func TestConnectionRevocationIsAtomicIdempotentAndScoped(t *testing.T) {
	f := newRevocationFixture(t)
	ctx := t.Context()
	connection := revocationID()
	current := f.grant(t, connection, 1, "current")
	replacement := f.grant(t, connection, 1, "replacement")
	other := f.grant(t, revocationID(), 1, "current")
	auth, err := identity.New(f.pool, f.station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	// Preserve an explicit pre-existing local administrator/session fixture.
	adminUser, adminOrg, adminSession := revocationID(), revocationID(), revocationID()
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) VALUES($1,'admin-fixture','fixture-non-login-hash')`, adminUser); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.organizations(organization_id,name) VALUES($1,'admin')`, adminOrg); err != nil {
		t.Fatal(err)
	}
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'admin')`, adminUser, adminOrg); err != nil {
		t.Fatal(err)
	}
	adminToken := strings.Repeat("b", 43)
	adminHash := sha256.Sum256([]byte(adminToken))
	if _, err = f.pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version)
 VALUES($1,$2,$3,$4,clock_timestamp(),clock_timestamp()+interval '1 hour',0)`, adminSession, adminUser, adminOrg, adminHash[:]); err != nil {
		t.Fatal(err)
	}
	in := ConnectionRevocationRequest{revocationID(), f.station, connection, 2}
	for range 2 {
		out, err := f.service.RevokeConnection(ctx, "studio-fixture", in)
		if err != nil || out != (ConnectionRevocationReceipt{in.OperationID, "revoked", 2}) {
			t.Fatal("revoke or exact replay failed", err)
		}
	}
	if f.state(t, current) != "revoked" || f.state(t, replacement) != "revoked" || f.state(t, other) != "current" || f.floor(t, connection) != 2 {
		t.Fatal("revocation scope differs")
	}
	if _, err = auth.Me(ctx, "preserved-admin", adminToken); err != nil {
		t.Fatal("business revocation affected administrator", err)
	}
	var operations, audits int
	if err = f.pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_credential_revocations),
 (SELECT count(*) FROM station.desktop_credential_audit)`).Scan(&operations, &audits); err != nil || operations != 1 || audits != 1 {
		t.Fatal("replay duplicated persistent facts", err)
	}
	for _, mutate := range []func(*ConnectionRevocationRequest){func(r *ConnectionRevocationRequest) { r.Epoch++ }, func(r *ConnectionRevocationRequest) { r.ConnectionID = revocationID() }} {
		bad := in
		mutate(&bad)
		if _, err = f.service.RevokeConnection(ctx, "rotated-studio-key", bad); !errors.Is(err, ErrRevocationConflict) {
			t.Fatal("operation rebound", err)
		}
	}
}

func TestConnectionRevocationLateEventsPreserveNewerGeneration(t *testing.T) {
	f := newRevocationFixture(t)
	ctx := t.Context()
	connection := revocationID()
	in := ConnectionRevocationRequest{revocationID(), f.station, connection, 2}
	if _, err := f.service.RevokeConnection(ctx, "studio-fixture", in); err != nil {
		t.Fatal(err)
	}
	newer := f.grant(t, connection, 3, "current")
	late := ConnectionRevocationRequest{revocationID(), f.station, connection, 1}
	if out, err := f.service.RevokeConnection(ctx, "studio-fixture", late); err != nil || out.Epoch != 1 {
		t.Fatal("late receipt must acknowledge original epoch", err)
	}
	if _, err := f.service.RevokeConnection(ctx, "studio-fixture", in); err != nil {
		t.Fatal(err)
	}
	if f.floor(t, connection) != 2 || f.state(t, newer) != "current" {
		t.Fatal("late revocation damaged newer generation")
	}
	if _, err := f.pool.Exec(ctx, `INSERT INTO station.desktop_credentials
 SELECT $1,credential_kind,$2,station_id,connection_id,organization_id,subject_id,mapping_id,mapping_epoch,
 client_id,device_id,host_product_id,scope_id,resource,connection_revision,2,user_revocation_version,
 issued_at,expires_at,'replacement',NULL,NULL FROM station.desktop_credentials WHERE credential_id=$3`, revocationID(), make([]byte, 32), newer); err == nil {
		t.Fatal("stale snapshot inserted after revocation")
	}
	// The database itself refuses revival, binding edits and a backwards floor.
	for _, sql := range []string{
		`UPDATE station.desktop_credentials SET authorization_epoch=2 WHERE credential_id=$1`,
		`UPDATE station.desktop_credentials SET connection_revision=2 WHERE credential_id=$1`,
		`UPDATE station.desktop_credential_epochs SET revoked_through_epoch=0 WHERE connection_id=$1`,
		`UPDATE station.desktop_credential_revocations SET authorization_epoch=3 WHERE operation_id=$1`,
	} {
		arg := newer
		if strings.Contains(sql, "epochs SET") {
			arg = connection
		}
		if strings.Contains(sql, "revocations SET") {
			arg = in.OperationID
		}
		if _, err := f.pool.Exec(ctx, sql, arg); err == nil {
			t.Fatal("immutable credential fact changed")
		}
	}
	if _, err := f.pool.Exec(ctx, `UPDATE station.desktop_credentials SET state='replacement' WHERE credential_id=$1`, newer); err == nil {
		t.Fatal("current credential demoted")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE station.desktop_credential_epochs SET revoked_through_epoch=3 WHERE connection_id=$1`, connection); err != nil {
		t.Fatal(err)
	}
	if _, err := f.pool.Exec(ctx, `UPDATE station.desktop_credentials SET state='current' WHERE credential_id=$1`, newer); err == nil {
		t.Fatal("revoked epoch accepted")
	}
}

func TestConnectionRevocationConcurrentReplicaDelivery(t *testing.T) {
	f := newRevocationFixture(t)
	ctx := t.Context()
	connection := revocationID()
	current := f.grant(t, connection, 1, "current")
	second, _ := NewRevocationService(f.pool, f.station)
	op := revocationID()
	var wg sync.WaitGroup
	results := make(chan error, 12)
	for i := range 12 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			service := f.service
			if i%2 == 0 {
				service = second
			}
			_, err := service.RevokeConnection(ctx, "studio-fixture", ConnectionRevocationRequest{op, f.station, connection, 2})
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.state(t, current) != "revoked" || f.floor(t, connection) != 2 {
		t.Fatal("replicas lost revocation")
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM station.desktop_credential_audit`).Scan(&count); err != nil || count != 1 {
		t.Fatal("replicas duplicated audit", err)
	}
	results = make(chan error, 8)
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := second.RevokeConnection(ctx, "studio-fixture", ConnectionRevocationRequest{revocationID(), f.station, connection, int64(i + 1)})
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	for err := range results {
		if err != nil {
			t.Fatal(err)
		}
	}
	if f.floor(t, connection) != 8 {
		t.Fatal("out-of-order transactions decreased floor")
	}
}

func TestConnectionRevocationCommitFailureAndCancellationRecover(t *testing.T) {
	f := newRevocationFixture(t)
	ctx := t.Context()
	connection := revocationID()
	current := f.grant(t, connection, 1, "current")
	in := ConnectionRevocationRequest{revocationID(), f.station, connection, 2}
	if _, err := f.pool.Exec(ctx, `CREATE FUNCTION station.fail_revocation_commit() RETURNS trigger LANGUAGE plpgsql AS $$
 BEGIN RAISE EXCEPTION 'fixture commit failure'; END $$;
 CREATE CONSTRAINT TRIGGER fail_revocation_commit AFTER INSERT ON station.desktop_credential_audit
 DEFERRABLE INITIALLY DEFERRED FOR EACH ROW EXECUTE FUNCTION station.fail_revocation_commit()`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.service.RevokeConnection(ctx, "studio-fixture", in); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("failed commit reported success", err)
	}
	if f.floor(t, connection) != 0 || f.state(t, current) != "current" {
		t.Fatal("failed commit leaked revocation")
	}
	var count int
	if err := f.pool.QueryRow(ctx, `SELECT count(*) FROM station.desktop_credential_revocations`).Scan(&count); err != nil || count != 0 {
		t.Fatal("failed commit leaked operation", err)
	}
	if _, err := f.pool.Exec(ctx, `DROP TRIGGER fail_revocation_commit ON station.desktop_credential_audit`); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := f.service.RevokeConnection(canceled, "studio-fixture", in); !errors.Is(err, ErrConnectionUnavailable) {
		t.Fatal("canceled operation succeeded", err)
	}
	if f.floor(t, connection) != 0 {
		t.Fatal("cancellation changed floor")
	}
	if _, err := f.service.RevokeConnection(ctx, "studio-fixture", in); err != nil {
		t.Fatal("original operation could not recover", err)
	}
	if f.floor(t, connection) != 2 || f.state(t, current) != "revoked" {
		t.Fatal("recovery failed")
	}
	if _, err := f.pool.Exec(ctx, `UPDATE station.desktop_credentials SET state='current',revoked_at=NULL WHERE credential_id=$1`, current); err == nil {
		t.Fatal("revoked credential revived")
	}
}

func TestConnectionRevocationInputBoundaries(t *testing.T) {
	s := &RevocationService{station: revocationID()}
	valid := ConnectionRevocationRequest{revocationID(), s.station, revocationID(), 1}
	for _, mutate := range []func(*ConnectionRevocationRequest){
		func(r *ConnectionRevocationRequest) { r.OperationID = uuid.NewString() }, func(r *ConnectionRevocationRequest) { r.StationID = revocationID() },
		func(r *ConnectionRevocationRequest) { r.ConnectionID = "invalid" }, func(r *ConnectionRevocationRequest) { r.Epoch = 0 }, func(r *ConnectionRevocationRequest) { r.Epoch = -1 },
	} {
		bad := valid
		mutate(&bad)
		if _, err := s.RevokeConnection(t.Context(), "studio-fixture", bad); err == nil {
			t.Fatal("invalid request accepted")
		}
	}
	if _, err := s.RevokeConnection(t.Context(), "invalid/key", valid); err == nil {
		t.Fatal("invalid audit source accepted")
	}
	if _, err := NewRevocationService(nil, s.station); err == nil {
		t.Fatal("missing database accepted")
	}
}
