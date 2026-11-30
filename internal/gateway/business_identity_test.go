package gateway

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func TestBusinessIdentityConditionalHeaders(t *testing.T) {
	for _, value := range []string{"", "*", `W/"1"`, `"01"`, `"0"`, `"-1"`, `"1", "2"`, `"9223372036854775808"`} {
		r := httptest.NewRequest("POST", "/", nil)
		r.Header.Set("If-Match", value)
		if _, ok := identityRevision(r); ok {
			t.Fatal("ambiguous or invalid revision accepted")
		}
	}
	r := httptest.NewRequest("POST", "/", nil)
	r.Header.Set("If-Match", `"1"`)
	if revision, ok := identityRevision(r); !ok || revision != 1 {
		t.Fatal("canonical revision refused")
	}
	r.Header.Add("If-Match", `"1"`)
	if _, ok := identityRevision(r); ok {
		t.Fatal("duplicate condition accepted")
	}
	id := uuid.Must(uuid.NewV7()).String()
	if mappingRevokeID(mappingsPath+"/"+id+"/revoke") != id {
		t.Fatal("canonical route refused")
	}
	for _, value := range []string{id + "/extra", "%2f" + id, strings.ToUpper(id), uuid.NewString()} {
		if mappingRevokeID(mappingsPath+"/"+value+"/revoke") != "" {
			t.Fatal("noncanonical identity route accepted")
		}
	}
	if memberDisableID(membersPath+"/"+id+"/disable") != id {
		t.Fatal("canonical member-disable route refused")
	}
	for _, query := range []string{"limit=0", "limit=101", "limit=01", "limit=+1", "limit=20&limit=20", "after=", "after=" + uuid.NewString(), "organization_id=other", "limit=20;after=x", "limit=%zz"} {
		r := httptest.NewRequest("GET", mappingsPath+"?"+query, nil)
		if _, _, err := mappingPagination(r); err == nil {
			t.Fatal("ambiguous pagination accepted", query)
		}
	}
	r = httptest.NewRequest("GET", mappingsPath+"?limit=100&after="+id, nil)
	if limit, after, err := mappingPagination(r); err != nil || limit != 100 || after != id {
		t.Fatal("canonical pagination refused")
	}
	r = httptest.NewRequest("GET", mappingsPath, strings.NewReader("{}"))
	if _, _, err := mappingPagination(r); err == nil {
		t.Fatal("GET body accepted")
	}
}

type testBusinessDirectory struct{ calls atomic.Int64 }

func (d *testBusinessDirectory) LookupMember(_ context.Context, q identity.DirectoryQuery) (identity.DirectoryMember, error) {
	d.calls.Add(1)
	return identity.DirectoryMember{DirectoryQuery: q, Active: true}, nil
}

func TestBusinessIdentityHTTPAdministration(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	auth, err := identity.New(pool, station, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	admin, err := auth.Bootstrap(ctx, "business-http-bootstrap", identity.BootstrapRequest{Username: "fixture", Password: "fixture-password", OrganizationName: "fixture-org"})
	if err != nil {
		t.Fatal(err)
	}
	directory := &testBusinessDirectory{}
	business, err := identity.NewBusinessService(auth, map[string]identity.BusinessDirectory{"center": directory})
	if err != nil {
		t.Fatal(err)
	}
	s := &Server{Identity: auth, BusinessIdentity: business, Logger: slog.New(slog.NewTextHandler(io.Discard, nil))}
	call := func(path, token, key, body, revision string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("POST", path, strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if key != "" {
			r.Header.Set("Idempotency-Key", key)
		}
		if revision != "" {
			r.Header.Set("If-Match", revision)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		if strings.Contains(w.Body.String(), admin.AccessToken) {
			t.Fatal("credential leaked in response")
		}
		return w
	}
	body := `{"provider_ref":"center","external_subject_ref":"subject-a","external_organization_ref":"external-org","directory_revision":"revision-1"}`
	if w := call(membersPath, "", "anonymous", body, ""); w.Code != 401 || directory.calls.Load() != 0 {
		t.Fatal("anonymous member administration reached provider", w.Code)
	}
	for _, invalid := range []string{
		strings.TrimSuffix(body, "}") + `,"organization_id":"other-org"}`,
		strings.TrimSuffix(body, "}") + `,"provider_ref":"center"}`,
	} {
		if w := call(membersPath, admin.AccessToken, "invalid", invalid, ""); w.Code != 400 {
			t.Fatal("strict administration schema accepted client identity or duplicate field", w.Code)
		}
	}
	if w := call(membersPath, admin.AccessToken, "", body, ""); w.Code != 400 {
		t.Fatal("mutation without idempotency key accepted")
	}
	if w := call(membersPath+"?organization_id=other", admin.AccessToken, "query", body, ""); w.Code != 400 {
		t.Fatal("client query overrode organization")
	}
	w := call(membersPath, admin.AccessToken, "member-create", body, "")
	var member identity.BusinessMember
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &member) != nil || member.Role != "member" || member.OrganizationID != admin.OrganizationID {
		t.Fatal("member HTTP creation failed", w.Code)
	}
	read := func(path, token string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		w := httptest.NewRecorder()
		s.ServeHTTP(w, r)
		return w
	}
	if w = read(mappingsPath, ""); w.Code != 401 {
		t.Fatal("anonymous caller read management mappings", w.Code)
	}
	if w = read(mappingsPath+"?organization_id=other", admin.AccessToken); w.Code != 400 {
		t.Fatal("query selected another organization", w.Code)
	}
	mapBody := strings.TrimSuffix(body, "}") + `,"local_member_ref":"` + member.UserID + `"}`
	w = call(mappingsPath, admin.AccessToken, "mapping-create", mapBody, "")
	var mapping identity.ExternalMapping
	if w.Code != 201 || json.Unmarshal(w.Body.Bytes(), &mapping) != nil || !mapping.Active {
		t.Fatal("mapping HTTP creation failed", w.Code)
	}
	w = read(mappingsPath+"?limit=1", admin.AccessToken)
	var page identity.MappingPage
	if w.Code != 200 || w.Header().Get("Cache-Control") != "no-store" || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 1 || page.Items[0].MappingID != mapping.MappingID {
		t.Fatal("management mapping list failed", w.Code)
	}
	for _, secret := range []string{"subject-a", "external-org", "revision-1", admin.AccessToken} {
		if strings.Contains(w.Body.String(), secret) {
			t.Fatal("management list exposed a restricted identity field")
		}
	}
	revokePath := mappingsPath + "/" + mapping.MappingID + "/revoke"
	if w = call(revokePath, admin.AccessToken, "mapping-revoke", `{"reason":"security"}`, `"2"`); w.Code != 412 {
		t.Fatal("stale conditional mapping mutation accepted", w.Code)
	}
	if w = call(revokePath, admin.AccessToken, "mapping-revoke", `{"reason":"security"}`, `"1"`); w.Code != 200 {
		t.Fatal("mapping HTTP revocation failed", w.Code)
	}
	if w = call(mappingsPath, admin.AccessToken, "mapping-create", mapBody, ""); w.Code != 409 {
		t.Fatal("old HTTP create resurrected mapping", w.Code)
	}
	// New association is revoked atomically with member disable, while replay
	// cannot manufacture another invalidation or restore the previous mapping.
	if w = call(mappingsPath, admin.AccessToken, "mapping-replacement", mapBody, ""); w.Code != 201 {
		t.Fatal("replacement mapping failed", w.Code)
	}
	disablePath := membersPath + "/" + member.UserID + "/disable"
	if w = call(disablePath, admin.AccessToken, "disable-invalid", `{"reason":"security"}`, `"1"`); w.Code != 400 {
		t.Fatal("unsupported disable precondition accepted", w.Code)
	}
	if w = call(membersPath+"/"+admin.UserID+"/disable", admin.AccessToken, "disable-admin", `{"reason":"security"}`, ""); w.Code != 404 {
		t.Fatal("member management targeted a local administrator", w.Code)
	}
	for range 2 {
		w = call(disablePath, admin.AccessToken, "disable-member", `{"reason":"membership_changed"}`, "")
		var disabled identity.DisabledBusinessMember
		if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &disabled) != nil || disabled.Active || disabled.UserID != member.UserID {
			t.Fatal("member disable or replay failed", w.Code)
		}
	}
	w = read(mappingsPath, admin.AccessToken)
	if w.Code != 200 || json.Unmarshal(w.Body.Bytes(), &page) != nil || len(page.Items) != 2 {
		t.Fatal("management history missing after disable", w.Code)
	}
	for _, item := range page.Items {
		if item.Active || item.MappingEpoch != 2 {
			t.Fatal("disable left a mapping active")
		}
	}
	var events int
	if err = pool.QueryRow(ctx, "SELECT count(*) FROM station.identity_mapping_invalidations").Scan(&events); err != nil || events != 2 {
		t.Fatal("HTTP disable/replay duplicated or lost invalidations", err)
	}

	s.BusinessIdentity, err = identity.NewBusinessService(auth, nil)
	if err != nil {
		t.Fatal(err)
	}
	before := directory.calls.Load()
	if w = call(membersPath, admin.AccessToken, "provider-missing", body, ""); w.Code != 503 || directory.calls.Load() != before {
		t.Fatal("unconfigured provider was substituted", w.Code)
	}
}
