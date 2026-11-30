package serviceidentity

import (
	"encoding/json"
	"github.com/google/uuid"
	"strings"
	"testing"
	"time"
)

func TestOperatorRequestStrictInputs(t *testing.T) {
	station := uuid.Must(uuid.NewV7()).String()
	for _, receiver := range []string{"core", "studio"} {
		route := "/internal/identity/desktop-oauth/v1/register"
		if receiver == "studio" {
			route = "/internal/identity/desktop-connections/context/v1"
		}
		base := map[string]any{"schema_version": 1, "receiver": receiver, "station_id": station, "action": "enroll", "key_id": "fixture-key", "token_sha256": strings.Repeat("ab", 32), "not_before": time.Now().UTC().Add(-time.Minute).Format(time.RFC3339Nano), "expires_at": time.Now().UTC().Add(time.Hour).Format(time.RFC3339Nano), "routes": []any{map[string]any{"method": "POST", "path": route}}}
		raw, _ := json.Marshal(base)
		op, err := ReadOperatorRequest(strings.NewReader(string(raw)), station, receiver)
		if err != nil || op == nil {
			t.Fatal("valid controlled enrollment refused")
		}
		for _, change := range []map[string]any{
			{"schema_version": 2}, {"receiver": "other"}, {"station_id": uuid.Must(uuid.NewV7()).String()},
			{"action": "rotate"}, {"key_id": "../fixture"}, {"token_sha256": strings.Repeat("AB", 32)},
			{"token_sha256": strings.Repeat("0", 64)}, {"token_sha256": strings.Repeat("a", 63)},
			{"not_before": nil}, {"expires_at": nil}, {"expires_at": time.Now().UTC().Add(31 * 24 * time.Hour).Format(time.RFC3339Nano)},
			{"routes": []any{}}, {"routes": []any{map[string]any{"method": "GET", "path": route}}},
			{"routes": []any{map[string]any{"method": "POST", "path": "/internal/*"}}},
			{"token": "DO_NOT_ACCEPT_OR_LOG_SECRET"}, {"extra": true},
		} {
			next := map[string]any{}
			for k, v := range base {
				next[k] = v
			}
			for k, v := range change {
				next[k] = v
			}
			data, _ := json.Marshal(next)
			if _, err := ReadOperatorRequest(strings.NewReader(string(data)), station, receiver); err == nil {
				t.Fatal("invalid operator input accepted")
			}
		}
		for _, data := range []string{string(raw) + "{}", strings.Replace(string(raw), `"key_id":`, `"key_id":"duplicate","key_id":`, 1), strings.Replace(string(raw), `"key_id":`, `"Key_ID":`, 1), strings.Repeat(" ", 16<<10) + string(raw)} {
			if _, err := ReadOperatorRequest(strings.NewReader(data), station, receiver); err == nil {
				t.Fatal("ambiguous or unbounded input accepted")
			}
		}
		for _, key := range []string{"schema_version", "receiver", "station_id", "action", "key_id", "token_sha256", "not_before", "expires_at", "routes"} {
			next := map[string]any{}
			for k, v := range base {
				if k != key {
					next[k] = v
				}
			}
			data, _ := json.Marshal(next)
			if _, err := ReadOperatorRequest(strings.NewReader(string(data)), station, receiver); err == nil {
				t.Fatal("incomplete enrollment accepted")
			}
		}
		revoke := `{"schema_version":1,"receiver":"` + receiver + `","station_id":"` + station + `","action":"revoke","key_id":"fixture-key"}`
		if _, err := ReadOperatorRequest(strings.NewReader(revoke), station, receiver); err != nil {
			t.Fatal("valid revocation refused")
		}
		if _, err := ReadOperatorRequest(strings.NewReader(strings.TrimSuffix(revoke, "}")+`,"token_sha256":"`+strings.Repeat("ab", 32)+`"}`), station, receiver); err == nil {
			t.Fatal("revocation accepted enrollment metadata")
		}
	}
	if _, err := ReadOperatorRequest(nil, station, "core"); err == nil {
		t.Fatal("nil reader accepted")
	}
	if err := (*OperatorRequest)(nil).Apply(t.Context(), nil); err == nil {
		t.Fatal("nil operation applied")
	}
	if err := (&OperatorRequest{}).Apply(t.Context(), nil); err == nil {
		t.Fatal("zero operation applied")
	}
}
