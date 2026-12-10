package gateway

import (
	"encoding/json"
	"errors"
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

// Guards below are evaluated before any identity call, so they run without a
// database (Identity is nil; reaching it would panic into a 500).
func TestAccountSettingsProtocolGuardsWithoutDatabase(t *testing.T) {
	s := &Server{Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	id := uuid.Must(uuid.NewV7()).String()
	item := selfMCPCredentialsPath + "/" + id
	probe := item + "/probe"
	secretPath := item + "/secret"
	type tc struct {
		name, method, path, body string
		mutate                   func(*http.Request)
		status                   int
	}
	set := func(k, v string) func(*http.Request) { return func(r *http.Request) { r.Header.Set(k, v) } }
	add := func(k string, v ...string) func(*http.Request) {
		return func(r *http.Request) {
			for _, x := range v {
				r.Header.Add(k, x)
			}
		}
	}
	chunked := func(r *http.Request) { r.TransferEncoding = []string{"chunked"}; r.ContentLength = -1 }
	cases := []tc{
		{"password GET", "GET", passwordPath, "", nil, 405},
		{"settings POST", "POST", stationSettingsPath, "{}", nil, 405},
		{"settings DELETE", "DELETE", stationSettingsPath, "", nil, 405},
		{"item GET", "GET", item, "", nil, 405},
		{"item POST", "POST", item, "{}", nil, 405},
		{"probe GET", "GET", probe, "", nil, 405},
		{"probe DELETE", "DELETE", probe, "", nil, 405},
		{"secret GET", "GET", secretPath, "", nil, 405},
		{"secret DELETE", "DELETE", secretPath, "", nil, 405},
		{"uuidv4 item", "DELETE", selfMCPCredentialsPath + "/" + uuid.NewString(), "", nil, 404},
		{"uppercase item", "DELETE", selfMCPCredentialsPath + "/" + strings.ToUpper(id), "", nil, 404},
		{"nested item", "DELETE", item + "/extra", "", nil, 404},
		{"unknown action", "POST", item + "/inspect", "{}", nil, 404},

		{"password query", "POST", passwordPath + "?x=1", `{}`, nil, 400},
		{"password bare query", "POST", passwordPath + "?", `{}`, nil, 400},
		{"password If-Match", "POST", passwordPath, `{}`, set("If-Match", `"1"`), 400},
		{"password Idempotency-Key", "POST", passwordPath, `{}`, set("Idempotency-Key", uuid.NewString()), 400},
		{"password X-User-Id", "POST", passwordPath, `{}`, set("X-User-Id", id), 400},
		{"password X-Organization-Admin", "POST", passwordPath, `{}`, set("X-Organization-Admin", "true"), 400},
		{"password encoding", "POST", passwordPath, `{}`, set("Content-Encoding", "gzip"), 400},
		{"password duplicate auth", "POST", passwordPath, `{}`, add("Authorization", "Bearer a", "Bearer b"), 400},
		{"password unknown field", "POST", passwordPath, `{"current_password":"a","new_password":"bbbbbbbbbbbb","extra":1}`, nil, 400},
		{"password duplicate field", "POST", passwordPath, `{"current_password":"a","current_password":"b","new_password":"bbbbbbbbbbbb"}`, nil, 400},
		{"password null", "POST", passwordPath, `{"current_password":null,"new_password":"bbbbbbbbbbbb"}`, nil, 400},
		{"password empty body", "POST", passwordPath, ``, nil, 400},

		{"settings GET If-Match", "GET", stationSettingsPath, "", set("If-Match", `"1"`), 400},
		{"settings GET body", "GET", stationSettingsPath, "{}", nil, 400},
		{"settings GET query", "GET", stationSettingsPath + "?a=b", "", nil, 400},
		{"settings PUT no If-Match", "PUT", stationSettingsPath, `{"display_name":"x"}`, nil, 400},
		{"settings PUT weak", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `W/"1"`), 400},
		{"settings PUT star", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `*`), 400},
		{"settings PUT leading zero", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `"01"`), 400},
		{"settings PUT zero", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `"0"`), 400},
		{"settings PUT plus", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `"+1"`), 400},
		{"settings PUT unquoted", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `1`), 400},
		{"settings PUT overflow", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `"9223372036854775808"`), 400},
		{"settings PUT duplicate", "PUT", stationSettingsPath, `{"display_name":"x"}`, add("If-Match", `"1"`, `"1"`), 400},
		{"settings PUT list", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("If-Match", `"1", "2"`), 400},
		{"settings PUT Idempotency-Key", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("Idempotency-Key", uuid.NewString()), 400},
		{"settings PUT org header", "PUT", stationSettingsPath, `{"display_name":"x"}`, set("X-Organization-Id", id), 400},
		{"settings PUT unknown", "PUT", stationSettingsPath, `{"display_name":"x","name":"y"}`, set("If-Match", `"1"`), 400},
		{"settings PUT null", "PUT", stationSettingsPath, `{"display_name":null}`, set("If-Match", `"1"`), 400},
		{"settings PUT text", "PUT", stationSettingsPath, `{"display_name":"x"}`, func(r *http.Request) { r.Header.Set("If-Match", `"1"`); r.Header.Set("Content-Type", "text/plain") }, 400},

		{"delete body", "DELETE", item, `{}`, set("If-Match", `"1"`), 400},
		{"delete chunked", "DELETE", item, ``, func(r *http.Request) { r.Header.Set("If-Match", `"1"`); chunked(r) }, 400},
		{"delete query", "DELETE", item + "?force=1", ``, set("If-Match", `"1"`), 400},
		{"delete Idempotency-Key", "DELETE", item, ``, func(r *http.Request) {
			r.Header.Set("If-Match", `"1"`)
			r.Header.Set("Idempotency-Key", uuid.NewString())
		}, 400},
		{"delete no If-Match", "DELETE", item, ``, nil, 400},
		{"delete weak", "DELETE", item, ``, set("If-Match", `W/"1"`), 400},
		{"delete leading zero", "DELETE", item, ``, set("If-Match", `"007"`), 400},
		{"probe If-Match", "POST", probe, `{}`, set("If-Match", `"1"`), 400},
		{"probe Idempotency-Key", "POST", probe, `{}`, set("Idempotency-Key", uuid.NewString()), 400},
		{"probe query", "POST", probe + "?x=1", `{}`, nil, 400},
		{"probe secret field", "POST", probe, `{"secret":"x"}`, nil, 400},
		{"probe empty", "POST", probe, ``, nil, 400},
		{"probe array", "POST", probe, `[]`, nil, 400},
		{"secret If-Match", "POST", secretPath, `{}`, set("If-Match", `"1"`), 400},
		{"secret Idempotency-Key", "POST", secretPath, `{}`, set("Idempotency-Key", uuid.NewString()), 400},
		{"secret query", "POST", secretPath + "?x=1", `{}`, nil, 400},
		{"secret extra field", "POST", secretPath, `{"secret":"x"}`, nil, 400},
		{"secret empty", "POST", secretPath, ``, nil, 400},
		{"secret array", "POST", secretPath, `[]`, nil, 400},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
			if c.body == "" {
				r.Body = http.NoBody
				r.ContentLength = 0
			}
			r.Header.Set("Content-Type", "application/json")
			if len(r.Header.Values("Authorization")) == 0 {
				r.Header.Set("Authorization", "Bearer "+strings.Repeat("a", 43))
			}
			if c.mutate != nil {
				c.mutate(r)
			}
			w := httptest.NewRecorder()
			s.ServeHTTP(w, r)
			if w.Code != c.status {
				t.Fatalf("status %d, want %d: %s", w.Code, c.status, w.Body.String())
			}
			if w.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing no-store")
			}
		})
	}
	w := httptest.NewRecorder()
	s.ServeHTTP(w, httptest.NewRequest("DELETE", stationSettingsPath, nil))
	if w.Header().Get("Allow") != "GET, PUT" {
		t.Fatal("Allow header", w.Header().Get("Allow"))
	}
}

func TestAccountSettingsFaultMapping(t *testing.T) {
	for err, want := range map[error]int{identity.Precondition: 412, identity.Locked: 423, identity.Denied: 403, identity.Unauthenticated: 401, identity.Revoked: 401, identity.Invalid: 400, errors.New("db"): 503} {
		w := httptest.NewRecorder()
		failure(w, "rid", err)
		if w.Code != want {
			t.Fatal(err, w.Code)
		}
	}
	w := httptest.NewRecorder()
	failure(w, "rid", identity.Precondition)
	if !strings.Contains(w.Body.String(), `"code":"PRECONDITION_FAILED"`) {
		t.Fatal(w.Body.String())
	}
	for err, want := range map[error]int{identity.Conflict: 409, identity.ErrCredentialLimit: 429, identity.Denied: 403, identity.ErrMCPCredentialCipherUnavailable: 503} {
		w := httptest.NewRecorder()
		credentialFailure(w, "rid", err)
		if w.Code != want || (want == 409 && strings.Contains(w.Body.String(), "initialized")) {
			t.Fatal(err, w.Code, w.Body.String())
		}
	}
	if settingsETag(42) != `"42"` {
		t.Fatal("etag format")
	}
}

func TestAccountSettingsHTTPJourney(t *testing.T) {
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
	svc.CoreVersion = Version
	pw := "journey-password-1"
	admin, err := svc.Bootstrap(ctx, "bootstrap", identity.BootstrapRequest{Username: "journey-owner", Password: pw, OrganizationName: "Journey"})
	if err != nil {
		t.Fatal(err)
	}
	memberID := uuid.Must(uuid.NewV7()).String()
	if _, err = pool.Exec(ctx, `INSERT INTO station.users(user_id,username,password_hash) SELECT $1,'journey-member',password_hash FROM station.users WHERE user_id=$2`, memberID, admin.UserID); err != nil {
		t.Fatal(err)
	}
	if _, err = pool.Exec(ctx, `INSERT INTO station.memberships(user_id,organization_id,role) VALUES($1,$2,'member')`, memberID, admin.OrganizationID); err != nil {
		t.Fatal(err)
	}
	member, err := svc.Login(ctx, "login", identity.LoginRequest{Username: "journey-member", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	other, err := svc.Login(ctx, "other", identity.LoginRequest{Username: "journey-owner", Password: pw})
	if err != nil {
		t.Fatal(err)
	}
	server := &Server{Identity: svc, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))}
	call := func(method, path, token, body string, headers map[string]string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(method, path, strings.NewReader(body))
		if body == "" {
			r.Body = http.NoBody
			r.ContentLength = 0
		} else {
			r.Header.Set("Content-Type", "application/json")
		}
		r.Header.Set("Authorization", "Bearer "+token)
		for k, v := range headers {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	// Identity context carries the new optional fields.
	if w := call("GET", "/identity/me", admin.AccessToken, "", nil); w.Code != 200 || !strings.Contains(w.Body.String(), `"station_name":"Journey 服务器"`) || !strings.Contains(w.Body.String(), `"identity_kind":"local_password"`) {
		t.Fatal("identity fields", w.Code, w.Body.String())
	}
	// Station settings.
	w := call("GET", stationSettingsPath, member.AccessToken, "", nil)
	if w.Code != 200 || w.Header().Get("ETag") != `"1"` || !strings.Contains(w.Body.String(), `"core_version":"`+Version+`"`) {
		t.Fatal("member GET", w.Code, w.Body.String())
	}
	if w = call("PUT", stationSettingsPath, member.AccessToken, `{"display_name":"x"}`, map[string]string{"If-Match": `"1"`}); w.Code != 403 {
		t.Fatal("member PUT", w.Code)
	}
	if w = call("PUT", stationSettingsPath, admin.AccessToken, `{"display_name":"x"}`, map[string]string{"If-Match": `"5"`}); w.Code != 412 || !strings.Contains(w.Body.String(), "PRECONDITION_FAILED") {
		t.Fatal("stale PUT", w.Code, w.Body.String())
	}
	if w = call("PUT", stationSettingsPath, admin.AccessToken, `{"display_name":"`+strings.Repeat("名", 65)+`"}`, map[string]string{"If-Match": `"1"`}); w.Code != 400 {
		t.Fatal("65-rune name", w.Code)
	}
	w = call("PUT", stationSettingsPath, admin.AccessToken, `{"display_name":"  Journey Station "}`, map[string]string{"If-Match": `"1"`})
	var settings identity.StationSettings
	if w.Code != 200 || w.Header().Get("ETag") != `"2"` || json.Unmarshal(w.Body.Bytes(), &settings) != nil || settings.DisplayName != "Journey Station" || settings.Revision != 2 {
		t.Fatal("admin PUT", w.Code, w.Body.String())
	}
	// Generic MCP key: omitted client_id, explicit empty/null rejected.
	key := uuid.NewString()
	if w = call("POST", selfMCPCredentialsPath, member.AccessToken, `{"label":"Generic","client_id":"","ttl_days":90}`, map[string]string{"Idempotency-Key": key}); w.Code != 400 {
		t.Fatal("explicit empty client", w.Code)
	}
	if w = call("POST", selfMCPCredentialsPath, member.AccessToken, `{"label":"Generic","client_id":null,"ttl_days":90}`, map[string]string{"Idempotency-Key": key}); w.Code != 400 {
		t.Fatal("null client", w.Code)
	}
	w = call("POST", selfMCPCredentialsPath, member.AccessToken, `{"label":"Generic","ttl_days":90}`, map[string]string{"Idempotency-Key": key})
	var created identity.MCPCredentialCreation
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &created) != nil || created.Credential.ClientID != "mcp" || !strings.HasPrefix(created.Credential.TokenPrefix, "vfs_") {
		t.Fatal("generic create", w.Code, w.Body.String())
	}
	if w = call("POST", selfMCPCredentialsPath, member.AccessToken, `{"label":"Generic","client_id":"mcp","ttl_days":90}`, map[string]string{"Idempotency-Key": key}); w.Code != 200 || strings.Contains(w.Body.String(), created.Secret) {
		t.Fatal("explicit mcp replay", w.Code)
	}
	w = call("GET", selfMCPCredentialsPath, member.AccessToken, "", nil)
	var page struct {
		Items []map[string]json.RawMessage `json:"items"`
	}
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 || len(page.Items[0]) != 11 || string(page.Items[0]["can_copy"]) != "true" || string(page.Items[0]["deleted_at"]) != "null" || string(page.Items[0]["last_used_at"]) != "null" {
		t.Fatal("list shape", w.Body.String())
	}
	id := created.Credential.ID
	w = call("POST", selfMCPCredentialsPath+"/"+id+"/secret", member.AccessToken, `{}`, nil)
	var revealed identity.MCPCredentialSecret
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &revealed) != nil || revealed.CredentialID != id || revealed.Secret != created.Secret {
		t.Fatal("reveal", w.Code, w.Body.String())
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/secret", admin.AccessToken, `{}`, nil); w.Code != 403 {
		t.Fatal("foreign reveal", w.Code)
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/secret", created.Secret, `{}`, nil); w.Code != 403 {
		t.Fatal("reveal with self_mcp", w.Code)
	}
	w = call("POST", selfMCPCredentialsPath+"/"+id+"/probe", member.AccessToken, `{}`, nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"ok":true`) || !strings.Contains(w.Body.String(), `"status":"active"`) || !strings.Contains(w.Body.String(), `"credential_id":"`+id+`"`) {
		t.Fatal("probe", w.Code, w.Body.String())
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/probe", admin.AccessToken, `{}`, nil); w.Code != 403 {
		t.Fatal("foreign probe", w.Code)
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/probe", created.Secret, `{}`, nil); w.Code != 403 {
		t.Fatal("probe with self_mcp", w.Code)
	}
	if w = call("GET", "/identity/business-me", created.Secret, "", nil); w.Code != 200 {
		t.Fatal("business-me", w.Code)
	}
	if w = call("DELETE", selfMCPCredentialsPath+"/"+id, member.AccessToken, "", map[string]string{"If-Match": `"3"`}); w.Code != 409 {
		t.Fatal("stale delete", w.Code)
	}
	if w = call("DELETE", selfMCPCredentialsPath+"/"+id, admin.AccessToken, "", map[string]string{"If-Match": `"1"`}); w.Code != 403 {
		t.Fatal("foreign delete", w.Code)
	}
	for range 2 {
		if w = call("DELETE", selfMCPCredentialsPath+"/"+id, member.AccessToken, "", map[string]string{"If-Match": `"1"`}); w.Code != 200 || w.Body.String() != `{"deleted":true,"credential_id":"`+id+`"}`+"\n" {
			t.Fatal("delete", w.Code, w.Body.String())
		}
	}
	if w = call("GET", "/identity/business-me", created.Secret, "", nil); w.Code != 401 {
		t.Fatal("deleted credential authenticated", w.Code)
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/probe", member.AccessToken, `{}`, nil); w.Code != 409 {
		t.Fatal("probe deleted", w.Code)
	}
	if w = call("POST", selfMCPCredentialsPath+"/"+id+"/secret", member.AccessToken, `{}`, nil); w.Code != 409 {
		t.Fatal("reveal deleted", w.Code)
	}
	if w = call("GET", selfMCPCredentialsPath, member.AccessToken, "", nil); w.Code != 200 || strings.Contains(w.Body.String(), id) {
		t.Fatal("tombstone listed", w.Body.String())
	}
	// Password change.
	if w = call("POST", passwordPath, admin.AccessToken, `{"current_password":"`+pw+`","new_password":"short"}`, nil); w.Code != 400 {
		t.Fatal("short password", w.Code)
	}
	if w = call("POST", passwordPath, admin.AccessToken, `{"current_password":"wrong-password","new_password":"journey-password-2"}`, nil); w.Code != 401 || !strings.Contains(w.Body.String(), "UNAUTHENTICATED") {
		t.Fatal("wrong current", w.Code)
	}
	if w = call("POST", passwordPath, admin.AccessToken, `{"current_password":"`+pw+`","new_password":"journey-password-2"}`, nil); w.Code != 200 || w.Body.String() != `{"changed":true}`+"\n" {
		t.Fatal("change", w.Code, w.Body.String())
	}
	if w = call("GET", "/identity/me", admin.AccessToken, "", nil); w.Code != 200 {
		t.Fatal("current session", w.Code)
	}
	if w = call("GET", "/identity/me", other.AccessToken, "", nil); w.Code != 401 || !strings.Contains(w.Body.String(), "SESSION_REVOKED") {
		t.Fatal("other session", w.Code, w.Body.String())
	}
}
