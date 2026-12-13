package migrations

import (
	"strings"
	"testing"
)

func TestGPUCardHoldsMigrationSequenceAndDDL(t *testing.T) {
	all, err := load()
	if err != nil {
		t.Fatal(err)
	}
	if Version < 40 || len(all) != Version {
		t.Fatalf("Version=%d len=%d", Version, len(all))
	}
	m := all[39]
	if m.version != 40 || m.name != "0040_gpu_card_holds.sql" || len(m.checksum) != 64 {
		t.Fatalf("unexpected 0040 metadata: %+v", m.name)
	}
	for _, fragment := range []string{
		"CREATE TABLE station.gpu_card_holds",
		"'scheduled', 'waiting', 'active', 'ending', 'closed', 'failed', 'cancelled'",
		"CHECK (deadline_at IS NULL OR deadline_at > start_at)",
		"UNIQUE (station_id, holder_app_id, idempotency_key)",
		"ADD COLUMN admin_deadline_at timestamptz",
		"'card', 'lease', 'residency', 'quota', 'reconcile', 'admin', 'hold'",
		"GRANT SELECT ON station.gpu_card_holds TO vf_t4_auditor",
		"GRANT SELECT, INSERT, UPDATE ON station.gpu_card_holds TO vf_gpu_runtime",
	} {
		if !strings.Contains(m.sql, fragment) {
			t.Fatal("0040 missing", fragment)
		}
	}
	for _, forbidden := range []string{"DROP TABLE", "DROP COLUMN", "TRUNCATE", "DELETE FROM", "GRANT DELETE"} {
		if strings.Contains(m.sql, forbidden) {
			t.Fatal("0040 contains forbidden statement", forbidden)
		}
	}
}
