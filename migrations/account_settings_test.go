package migrations

import (
	"context"
	"strings"
	"testing"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
)

// Frozen checksums of every migration before 0039. Any byte change to a
// historical migration breaks installed Stations (history mismatch).
var frozenMigrationChecksums = map[string]string{
	"0001_identity.sql":                           "9e8cdb2d5cc6a7540359417f43ecd5db1135e665efaef5f67b5b2c20423d8f59",
	"0002_audit.sql":                              "f5f19d8c33136ff743cc3dad52994530b4a5a3e7079ca68ff26e97260f8f19a5",
	"0003_app_operations.sql":                     "7dbcff0f6d45510dbca1bfb3904382194564d55d0960f95b4d85f0df42b7c6ff",
	"0004_runtime_apps.sql":                       "1bf957d4617689d4f32f4c9f588752b2ddea0c8c8d4dec483bef9487f496841b",
	"0005_app_adoption.sql":                       "6d22764f836e2e73cd8be3b62f0048d7d545a272a39763db143aa30bc5b15337",
	"0006_mcp_credentials.sql":                    "5ccef334046c8c386f2d181ed3f4a1ce1e6831dee0ed69a4204abe2d0f10a87f",
	"0007_runtime_instance_workspaces.sql":        "f5a813e5aad0d6498d70bd17585eb7ca058db16a0f2d31dded841b2fe42a155e",
	"0008_runtime_instance_executions.sql":        "37d8041600a4f7f597abff04a01b604fae918c0e21e09e2cf594e51287923541",
	"0009_egress_proxies.sql":                     "53608ad464704c38c42498acad688bf365aa6b775d27bd042b72b1c35d9eb1e2",
	"0010_app_installations.sql":                  "e1e84b373b1b0f8f57aa20d1fb42d875d302442a4d6f08be29cc958c9a23dccc",
	"0011_preinstalled_release_bindings.sql":      "4cbbea26fa6b3dce0549dd755ea4308a6d0894e973d4028ddf0a6de7b7cdecbe",
	"0012_app_instance_starts.sql":                "0239b449e330a85c4c63d51a4d398d46341a5e0ce060d1628c740ae0cfcd452c",
	"0013_app_instance_stops.sql":                 "63444891ce6009ed0492a9c1356e307046203f02103412f53d1b2463b6b1b31e",
	"0014_app_installation_transitions.sql":       "17b71633daa9e50ddff602357e8c0dcf07a3767f08f8c490a600f4f4a14be3dc",
	"0015_runtime_management_transitions.sql":     "52c50c7942a31253bed3c39caf5c4f46c71f80c2de41949c7bec8ed9d1db95d9",
	"0016_appcenter_operation_inputs.sql":         "a629dd2484a4cb2a370c296db3385d44fe8f81710d770bf2d5fe9ad9b5f89588",
	"0017_runtime_management_release.sql":         "59822655fa293a777679ef874b3aabfd02138548f51c6c7c91b3d9c96ae17903",
	"0018_app_state.sql":                          "f0a96a3cc8df087519eb1115e22670a5a86bce0f668b7daadcda57887e456f02",
	"0019_runtime_management_cancellation.sql":    "8e3e126da41c784afea947047f008d04c7bc48ef2e1b518392f846a1369b0fe8",
	"0020_runtime_preflight_rejection.sql":        "9d1814d6bd1263712017ae8835e2295e01023ae612818e1b845e184ed0330d25",
	"0021_appcenter_upgrade_action.sql":           "51fe9a0eebc27a9d604107155bb7a262da290d0f7e18f8c9c6857e17cd3c35cf",
	"0022_world_forward_recovery.sql":             "5b460cc253f085772af95c0dc97b4edc135808fe07e007a01b37743118bcadc8",
	"0023_gpu_scheduler_leases_and_residency.sql": "107fb12cdbe2ad9defe16d7f0a01895c49cb234afd21185c582eec60960271a5",
	"0024_comfyui_model_cache_and_catalog.sql":    "128bf4a48400d03757235abe824deeda7a1014218da9546a1e3d7b5cb2a47d8a",
	"0025_business_identity.sql":                  "61ac1cd10cd923cf9a8dbf027dfaca6ac2c03ba81e34f7b17df3626b230a01e6",
	"0026_desktop_oauth_registration.sql":         "82fbcfc149c118619ab52f9d0a1d250121bfbd3cf700bb5e0ea9e08b75be4e66",
	"0027_identity_service_auth.sql":              "52438c2d948c5de042d793419741351ac979c71f6e3bfdde9fcf207c11d886a7",
	"0028_desktop_credential_revocations.sql":     "b8617b640dbd56d4538c8600a7e802a4ed728394231e2041f1555b0314a221a0",
	"0029_desktop_oauth_authorizations.sql":       "2bf36d26a1b6863e6f1dab1484fd04f8349ca2cacf5433434b877e980d6a17c6",
	"0030_business_browser_sessions.sql":          "0b8cf8dcae0a9b7643b42e7af7f7a3c95717b9ad7007da1586b5b4be4f006fe6",
	"0031_business_login_intents.sql":             "c0c6d88d8c7de2b505ade0048d017e853b5fb597a07556387f496eba1b5bf150",
	"0032_self_mcp_credentials.sql":               "64e5e54e9c93826c572b9071eb79444c5e53f97f01e58b46a3f0a9c30b98a2d8",
	"0033_local_member_activation.sql":            "cdb590881ff38bfad5cfe0d7ff9939992756d2c4b2e9fe155dd7a50f0e789900",
	"0034_runtime_oci_binding.sql":                "a71f7dc70a6ce3d838735d4d5cefdee9d093b8ca6a7f727d318a7ee415877947",
	"0035_appcenter_force_upgrade.sql":            "82975d20a216f98836724b14a03fa7aa199036f4b8b396a6bc493d64ca7d8e2c",
	"0036_appcenter_lifecycle_v2.sql":             "0b5744c9c183782f772e3c10aa0ab8c31c03ee47b7c45da3e03f9c4bc41723d9",
	"0037_operator_remove_options.sql":            "d8b2934b41ac0b54a13a8cc87f92b295ed8404de1ea27ae4b1ada6cce2b676a8",
	"0038_studio_account_settings.sql":            "c1d891541b26699dfec2bfe3cfed72ddf7f84504a96fea29c3489f0c90444f83",
}

func TestHistoricalMigrationsAreByteFrozen(t *testing.T) {
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if len(frozenMigrationChecksums) != 38 {
		t.Fatal("golden list must cover 0001-0038", len(frozenMigrationChecksums))
	}
	for _, m := range all[:38] {
		if want, ok := frozenMigrationChecksums[m.name]; !ok || want != m.checksum {
			t.Fatalf("historical migration %s changed: %s", m.name, m.checksum)
		}
	}
}

func TestAccountSettingsMigrationSequenceAndDDL(t *testing.T) {
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if Version != 39 || len(all) != Version || servingSchemaFloor != Version {
		t.Fatalf("Version=%d len=%d floor=%d", Version, len(all), servingSchemaFloor)
	}
	m := all[37]
	if m.version != 38 || m.name != "0038_studio_account_settings.sql" || len(m.checksum) != 64 {
		t.Fatalf("unexpected 0038 metadata: %+v", m.name)
	}
	m39 := all[38]
	if m39.version != 39 || m39.name != "0039_studio_mcp_key_copy.sql" || len(m39.checksum) != 64 {
		t.Fatalf("unexpected 0039 metadata: %+v", m39.name)
	}
	for _, fragment := range []string{
		"ADD COLUMN secret_ciphertext bytea",
		"ADD COLUMN secret_key_id text NOT NULL DEFAULT ''",
		"ADD CONSTRAINT self_mcp_credentials_secret_ciphertext_check",
		"octet_length(secret_ciphertext) >= 29",
		"octet_length(secret_ciphertext) <= 256",
	} {
		if !strings.Contains(m39.sql, fragment) {
			t.Fatal("0039 missing", fragment)
		}
	}
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM"} {
		if strings.Contains(m39.sql, forbidden) {
			t.Fatal("0039 contains forbidden statement", forbidden)
		}
	}
	for _, fragment := range []string{
		"ADD COLUMN display_name text NOT NULL DEFAULT ''",
		"ADD COLUMN revision bigint NOT NULL DEFAULT 1",
		"ADD COLUMN updated_at timestamptz NOT NULL DEFAULT now()",
		"ADD CONSTRAINT configuration_display_name_check",
		"char_length(display_name) <= 64 AND btrim(display_name) = display_name AND display_name !~ '[\\x00-\\x1F\\x7F]'",
		"ADD CONSTRAINT configuration_revision_check",
		"CHECK (revision > 0)",
		"DROP CONSTRAINT self_mcp_credentials_client_id_check",
		"ADD CONSTRAINT self_mcp_credentials_client_id_check",
		"CHECK (client_id IN ('mcp', 'workbuddy', 'codex', 'antigravity'))",
		"ALTER COLUMN client_id SET DEFAULT 'mcp'",
		"ADD COLUMN token_prefix text NOT NULL DEFAULT ''",
		"ADD COLUMN last_used_at timestamptz",
		"ADD COLUMN deleted_at timestamptz",
		"ADD CONSTRAINT self_mcp_credentials_token_prefix_check",
		"CHECK (char_length(token_prefix) <= 24)",
	} {
		if !strings.Contains(m.sql, fragment) {
			t.Fatal("0038 missing", fragment)
		}
	}
	// Forward-only, non-destructive: no table rebuild, no ledger loss, and
	// created_at / expires_at / revoked_at are never duplicated in metadata.
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM", "ADD COLUMN created_at", "ADD COLUMN expires_at", "ADD COLUMN revoked_at", "DROP CONSTRAINT sessions_owner_unique", "ALTER COLUMN creation_key", "ALTER COLUMN request_sha256", "ALTER COLUMN revision"} {
		if strings.Contains(m.sql, forbidden) {
			t.Fatal("0038 contains forbidden statement", forbidden)
		}
	}
}

func TestAccountSettingsUpgrade37To38PreservesLegacyCredentials(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if err = apply(ctx, pool, station, all[:37]); err != nil {
		t.Fatal(err)
	}
	if err = check(ctx, pool, station, all, 38); err == nil {
		t.Fatal("38 serving check admitted a 37 schema")
	}
	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()
	cred := uuid.Must(uuid.NewV7()).String()
	key := uuid.NewString()
	if _, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) VALUES($1,'legacy-owner','x')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.organizations(organization_id,name) VALUES($1,'Legacy Org')`, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind) VALUES($1,$2,$3,decode(repeat('ab',32),'hex'),now(),now()+interval '7 days',0,'self_mcp')`, cred, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,client_id,creation_key,request_sha256) VALUES($1,$2,$3,'Legacy WorkBuddy','workbuddy',$4,decode(repeat('cd',32),'hex'))`, cred, user, org, key); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,client_id,creation_key,request_sha256) VALUES($1,$2,$3,'x','mcp',$4,decode(repeat('cd',32),'hex'))`, uuid.Must(uuid.NewV7()).String(), user, org, uuid.NewString()); err == nil {
		t.Fatal("37 schema accepted generic mcp client")
	}
	for range 2 {
		if err = Apply(ctx, pool, station); err != nil {
			t.Fatal("37->38 upgrade failed", err)
		}
	}
	if err = Check(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	var label, client, prefix string
	var lastUsed, deleted *string
	var revision int64
	if err = pool.QueryRow(ctx, `SELECT label,client_id,token_prefix,last_used_at::text,deleted_at::text,revision FROM station.self_mcp_credentials WHERE credential_id=$1`, cred).Scan(&label, &client, &prefix, &lastUsed, &deleted, &revision); err != nil {
		t.Fatal(err)
	}
	if label != "Legacy WorkBuddy" || client != "workbuddy" || prefix != "" || lastUsed != nil || deleted != nil || revision != 1 {
		t.Fatal("legacy credential changed by upgrade", label, client, prefix, revision)
	}
	var name string
	var cfgRevision int64
	if err = pool.QueryRow(ctx, `SELECT display_name,revision FROM station.configuration WHERE singleton`).Scan(&name, &cfgRevision); err != nil || name != "" || cfgRevision != 1 {
		t.Fatal("configuration defaults", name, cfgRevision, err)
	}
	// Catalog: real constraints, column types and default.
	for _, c := range []string{"configuration_display_name_check", "configuration_revision_check", "self_mcp_credentials_client_id_check", "self_mcp_credentials_token_prefix_check", "sessions_owner_unique"} {
		var exists bool
		if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conname=$1 AND connamespace='station'::regnamespace)`, c).Scan(&exists); err != nil || !exists {
			t.Fatal("constraint missing", c, err)
		}
	}
	var unique bool
	if err = pool.QueryRow(ctx, `SELECT EXISTS(SELECT 1 FROM pg_constraint WHERE conrelid='station.self_mcp_credentials'::regclass AND contype='u'
 AND pg_get_constraintdef(oid)='UNIQUE (user_id, organization_id, creation_key)')`).Scan(&unique); err != nil || !unique {
		t.Fatal("creation ledger unique constraint lost", err)
	}
	var def string
	if err = pool.QueryRow(ctx, `SELECT pg_get_expr(adbin,adrelid) FROM pg_attrdef WHERE adrelid='station.self_mcp_credentials'::regclass
 AND adnum=(SELECT attnum FROM pg_attribute WHERE attrelid='station.self_mcp_credentials'::regclass AND attname='client_id')`).Scan(&def); err != nil || !strings.Contains(def, "'mcp'") {
		t.Fatal("client_id default", def, err)
	}
	for col, typ := range map[string]string{"display_name": "text", "revision": "bigint", "updated_at": "timestamp with time zone"} {
		var got string
		if err = pool.QueryRow(ctx, `SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='station.configuration'::regclass AND attname=$1 AND attnotnull`, col).Scan(&got); err != nil || got != typ {
			t.Fatal("configuration column", col, got, err)
		}
	}
	for col, typ := range map[string]string{"token_prefix": "text", "last_used_at": "timestamp with time zone", "deleted_at": "timestamp with time zone"} {
		var got string
		if err = pool.QueryRow(ctx, `SELECT format_type(atttypid,atttypmod) FROM pg_attribute WHERE attrelid='station.self_mcp_credentials'::regclass AND attname=$1`, col).Scan(&got); err != nil || got != typ {
			t.Fatal("credential column", col, got, err)
		}
	}
	// Generic client accepted after upgrade, unknown still rejected; default is mcp.
	genericID := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind)
  VALUES($1,$2,$3,decode(repeat('ef',32),'hex'),now(),now()+interval '7 days',0,'self_mcp')`, genericID, user, org); err != nil {
		t.Fatal("generic session insert rejected", err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,creation_key,request_sha256,token_prefix) VALUES($1,$2,$3,'Generic',$4,decode(repeat('cd',32),'hex'),'vfs_••••abcd')`, genericID, user, org, uuid.NewString()); err != nil {
		t.Fatal("generic default client rejected", err)
	}
	for _, bad := range []string{
		`UPDATE station.self_mcp_credentials SET client_id='unknown' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET token_prefix=repeat('x',25) WHERE credential_id='` + cred + `'`,
		`UPDATE station.configuration SET display_name=repeat('名',65)`,
		`UPDATE station.configuration SET display_name=' padded'`,
		`UPDATE station.configuration SET display_name='bad' || chr(1)`,
		`UPDATE station.configuration SET display_name='bad' || chr(127)`,
		`UPDATE station.configuration SET revision=0`,
	} {
		if _, err = pool.Exec(ctx, bad); err == nil {
			t.Fatal("constraint accepted", bad)
		}
	}
	if _, err = pool.Exec(ctx, `UPDATE station.configuration SET display_name=repeat('名',64)`); err != nil {
		t.Fatal("64-rune display name rejected", err)
	}
}

func TestAccountSettingsUpgrade38To39AndCiphertextConstraints(t *testing.T) {
	ctx := context.Background()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if err = apply(ctx, pool, station, all[:38]); err != nil {
		t.Fatal(err)
	}
	if err = check(ctx, pool, station, all, 39); err == nil {
		t.Fatal("39 serving check admitted a 38 schema")
	}
	user := uuid.Must(uuid.NewV7()).String()
	org := uuid.Must(uuid.NewV7()).String()
	cred := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) VALUES($1,'pre39-owner','x')`, user); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.organizations(organization_id,name) VALUES($1,'Pre39 Org')`, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.sessions(session_id,user_id,organization_id,token_hash,issued_at,expires_at,revocation_version,credential_kind) VALUES($1,$2,$3,decode(repeat('11',32),'hex'),now(),now()+interval '30 days',0,'self_mcp')`, cred, user, org); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.self_mcp_credentials(credential_id,user_id,organization_id,label,creation_key,request_sha256,token_prefix) VALUES($1,$2,$3,'Pre39 Key',$4,decode(repeat('22',32),'hex'),'vfs_••••9a4c')`, cred, user, org, uuid.NewString()); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err = Apply(ctx, pool, station); err != nil {
			t.Fatal("38->39 upgrade failed", err)
		}
	}
	if err = Check(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	var cipherBytes []byte
	var keyID string
	if err = pool.QueryRow(ctx, `SELECT secret_ciphertext,secret_key_id FROM station.self_mcp_credentials WHERE credential_id=$1`, cred).Scan(&cipherBytes, &keyID); err != nil {
		t.Fatal(err)
	}
	if cipherBytes != nil || keyID != "" {
		t.Fatalf("expected pre-0039 row to have nil ciphertext and empty key id: len=%d key=%q", len(cipherBytes), keyID)
	}
	for _, bad := range []string{
		`UPDATE station.self_mcp_credentials SET secret_key_id='v1' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',71),'hex'),secret_key_id='' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',28),'hex'),secret_key_id='v1' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',257),'hex'),secret_key_id='v1' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',71),'hex'),secret_key_id=' v1 ' WHERE credential_id='` + cred + `'`,
		`UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',71),'hex'),secret_key_id=repeat('k',33) WHERE credential_id='` + cred + `'`,
	} {
		if _, err = pool.Exec(ctx, bad); err == nil {
			t.Fatal("0039 constraint accepted invalid paired state:", bad)
		}
	}
	if _, err = pool.Exec(ctx, `UPDATE station.self_mcp_credentials SET secret_ciphertext=decode(repeat('aa',71),'hex'),secret_key_id='v1' WHERE credential_id=$1`, cred); err != nil {
		t.Fatal("valid 71-byte ciphertext rejected", err)
	}
}
