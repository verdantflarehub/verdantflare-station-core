package operations

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"strings"
	"testing"
)

func TestUpdateLogSafeReason(t *testing.T) {
	e := UpdateLogEntry{Result: "failed"}
	e.setFailure("CONFLICT", "INSTALLATION_BUSY: application has in-flight calls (6 in-flight calls); upgrade was not executed")
	if e.ReasonCode != "INSTALLATION_BUSY" || e.InFlight == nil || *e.InFlight != 6 {
		t.Fatalf("%+v", e)
	}
	for _, code := range []string{"CONFLICT", "sensitive", "INSTALLATION_BUSY_OTHER"} {
		e := UpdateLogEntry{Result: "failed"}
		e.setFailure(code, "INSTALLATION_BUSY_OTHER: sensitive")
		b, _ := json.Marshal(e)
		if e.ReasonCode == "INSTALLATION_BUSY" || strings.Contains(string(b), "sensitive") {
			t.Fatal(string(b))
		}
	}
	success := UpdateLogEntry{Result: "succeeded"}
	success.setFailure("CONFLICT", "INSTALLATION_BUSY")
	if success.ReasonCode != "" {
		t.Fatal(success)
	}
}

func TestUpdateLogRejectsWrongStation(t *testing.T) {
	s := Service{StationID: "a"}
	_, err := s.UpdateLog(context.Background(), identity.IdentityContext{StationID: "b", Roles: []string{"member"}, Scopes: []string{"identity:read"}}, "apimart")
	if !errors.Is(err, identity.Denied) {
		t.Fatal(err)
	}
}
