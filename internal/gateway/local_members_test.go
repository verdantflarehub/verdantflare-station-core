package gateway

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestLocalMemberHTTPJourneyAndGuards(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	svc, err := identity.New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err = svc.SetMCPCredentialEncryptionKey([]byte("0123456789abcdef0123456789abcdef")); err != nil {
		t.Fatal(err)
	}
	admin, err := svc.Bootstrap(ctx, "bootstrap", identity.BootstrapRequest{Username: "local-owner", Password: uuid.NewString(), OrganizationName: "Local member test"})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Identity: svc, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	key := uuid.NewString()
	call := func(method, path, token, body string, mutate func(*http.Request)) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if path == localMembersPath && method == "POST" {
			r.Header.Set("Idempotency-Key", key)
		}
		if strings.HasSuffix(path, "/disable") || strings.HasSuffix(path, "/activation") {
			r.Header.Set("If-Match", `"2"`)
		}
		if mutate != nil {
			mutate(r)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	created := call("POST", localMembersPath, admin.AccessToken, `{"username":"http-local-member"}`, nil)
	if created.Code != 201 || created.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("create route failed", created.Code)
	}
	var in identity.LocalMemberCreation
	if json.Unmarshal(created.Body.Bytes(), &in) != nil || in.ActivationCode == "" {
		t.Fatal("invalid create response")
	}
	for _, test := range []struct {
		name, path, body string
		mutate           func(*http.Request)
	}{
		{"role", localMembersPath, `{"username":"intruder","role":"admin"}`, nil},
		{"duplicate", localMembersPath, `{"username":"first","username":"second"}`, nil},
		{"claimed-org", localMembersPath, `{"username":"intruder"}`, func(r *http.Request) { r.Header.Set("X-Organization-Id", station) }},
		{"duplicate-auth", localMembersPath, `{"username":"intruder"}`, func(r *http.Request) { r.Header.Add("Authorization", "Bearer other") }},
		{"query", localMembersPath + "?role=admin", `{"username":"intruder"}`, nil},
	} {
		t.Run(test.name, func(t *testing.T) {
			if w := call("POST", test.path, admin.AccessToken, test.body, test.mutate); w.Code != 400 {
				t.Fatal("ambiguous mutation accepted", w.Code)
			}
		})
	}
	if w := call("POST", localMembersPath, "", `{"username":"anonymous"}`, nil); w.Code != 401 {
		t.Fatal("anonymous created member", w.Code)
	}
	password := uuid.NewString()
	activation, _ := json.Marshal(identity.MemberActivationRequest{Username: in.Member.Username, ActivationCode: in.ActivationCode, Password: password})
	if w := call("POST", memberActivationPath, admin.AccessToken, string(activation), nil); w.Code != 400 {
		t.Fatal("activation consumed manager credentials", w.Code)
	}
	if w := call("POST", memberActivationPath, "", string(activation), nil); w.Code != 201 {
		t.Fatal("activation HTTP failed", w.Code)
	}
	if w := call("POST", memberActivationPath, "", string(activation), nil); w.Code != 400 || !strings.Contains(w.Body.String(), "ACTIVATION_INVALID") {
		t.Fatal("activation replay was not uniformly denied", w.Code)
	}
	loginBody, _ := json.Marshal(identity.LoginRequest{Username: in.Member.Username, Password: password})
	login := call("POST", "/identity/login", "", string(loginBody), nil)
	if login.Code != 201 {
		t.Fatal("normal member login failed", login.Code)
	}
	var member identity.Session
	if json.Unmarshal(login.Body.Bytes(), &member) != nil || len(member.Roles) != 1 || member.Roles[0] != "member" {
		t.Fatal("member login claims failed")
	}
	if w := call("GET", localMembersPath, member.AccessToken, "", nil); w.Code != 403 {
		t.Fatal("member read administrator roster", w.Code)
	}
	workbuddyClient := "workbuddy"
	credential, err := svc.CreateMCPCredential(ctx, "member-self", member.AccessToken, uuid.NewString(), identity.MCPCredentialRequest{Label: "Member", ClientID: &workbuddyClient, TTLDays: 7})
	if err != nil {
		t.Fatal(err)
	}
	if w := call("GET", localMembersPath, credential.Secret, "", nil); w.Code != 403 {
		t.Fatal("MCP entered management", w.Code)
	}
	if w := call("GET", localMembersPath+"?after="+in.Member.UserID, admin.AccessToken, "", nil); w.Code != 200 {
		t.Fatal("pagination failed", w.Code)
	}
	if w := call("POST", localMembersPath+"/"+admin.UserID+"/disable", admin.AccessToken, "{}", nil); w.Code != 403 {
		t.Fatal("administrator target accepted", w.Code)
	}
	if w := call("POST", localMembersPath+"/"+in.Member.UserID+"/disable", admin.AccessToken, "{}", nil); w.Code != 200 {
		t.Fatal("disable HTTP failed", w.Code)
	}
	if w := call("GET", "/identity/business-me", credential.Secret, "", nil); w.Code != 401 && w.Code != 403 {
		t.Fatal("disabled MCP remained usable", w.Code)
	}
	if w := call("GET", "/identity/business-me", admin.AccessToken, "", nil); w.Code != 200 {
		t.Fatal("other session affected", w.Code)
	}
}
