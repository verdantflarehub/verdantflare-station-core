package gateway

import (
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"net/http/httptest"
	"testing"
)

func TestUpdateLogReadGate(t *testing.T) {
	if !isAppCenterReadRoute("/appcenter/v2/logs") {
		t.Fatal("not a read route")
	}
	s := Server{}
	for _, tc := range []struct {
		query  string
		member bool
		want   int
	}{
		{"appId=apimart", false, 403}, {"appId=apimart", true, 503}, {"appId=a&appId=b", true, 400}, {"appId=a&organizationId=x", true, 400}, {"appId=../x", true, 400},
	} {
		var user identity.IdentityContext
		if tc.member {
			user.Roles = []string{"member"}
			user.Scopes = []string{"identity:read"}
		}
		w := httptest.NewRecorder()
		r := httptest.NewRequest("GET", "/appcenter/v2/logs?"+tc.query, nil)
		s.serveUpdateLog(w, r, r.Context(), "req", user)
		if w.Code != tc.want || w.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("%+v: %d", tc, w.Code)
		}
	}
}
