package gateway

import (
	"bytes"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

// Explicit peer for the cross-repository Studio integration test. It uses a
// disposable database and loopback HTTP; credentials never enter test output.
func TestMCPConnectionPeer(t *testing.T) {
	dir := os.Getenv("VF_SELF_MCP_PEER_DIR")
	if dir == "" {
		t.Skip("explicit private peer directory required")
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm() != 0700 {
		t.Fatal("private peer directory required")
	}
	ctx := t.Context()
	db := testdb.New(t)
	stationID := uuid.Must(uuid.NewV7()).String()
	if migrations.Apply(ctx, db, stationID) != nil {
		t.Fatal("peer migration failed")
	}
	service, err := identity.New(db, stationID, time.Hour)
	if err != nil {
		t.Fatal("peer identity setup failed")
	}
	password := uuid.NewString() + uuid.NewString()
	adminPassword := uuid.NewString() + uuid.NewString()
	admin, err := service.Bootstrap(ctx, "peer-bootstrap", identity.BootstrapRequest{Username: "fixture-owner", Password: adminPassword, OrganizationName: "Integration"})
	if err != nil {
		t.Fatal("peer bootstrap failed")
	}
	server := httptest.NewServer(&Server{Identity: service, Logger: slog.New(slog.NewJSONHandler(io.Discard, nil))})
	defer server.Close()
	users := []string{}
	for _, name := range []string{"fixture-member", "fixture-other"} {
		body, _ := json.Marshal(identity.LocalMemberRequest{Username: name})
		r, _ := http.NewRequestWithContext(ctx, "POST", server.URL+localMembersPath, bytes.NewReader(body))
		r.Header.Set("Authorization", "Bearer "+admin.AccessToken)
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("Idempotency-Key", uuid.NewString())
		response, e := http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal("formal member creation failed")
		}
		var created identity.LocalMemberCreation
		code := response.StatusCode
		e = json.NewDecoder(response.Body).Decode(&created)
		response.Body.Close()
		if e != nil || code != 201 || created.ActivationCode == "" {
			t.Fatal("formal member creation rejected", code)
		}
		body, _ = json.Marshal(identity.MemberActivationRequest{Username: name, ActivationCode: created.ActivationCode, Password: password})
		r, _ = http.NewRequestWithContext(ctx, "POST", server.URL+memberActivationPath, bytes.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		response, e = http.DefaultClient.Do(r)
		if e != nil {
			t.Fatal("formal activation failed")
		}
		code = response.StatusCode
		response.Body.Close()
		if code != 201 {
			t.Fatal("formal activation rejected", code)
		}
		users = append(users, created.Member.UserID)
	}
	data, _ := json.Marshal(map[string]string{"core_url": server.URL, "username": "fixture-member", "other_username": "fixture-other", "password": password, "user_id": users[0], "other_user_id": users[1], "organization_id": admin.OrganizationID, "admin_username": admin.Username, "admin_password": adminPassword})
	file := filepath.Join(dir, "peer.json")
	f, err := os.OpenFile(file+".pending", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		t.Fatal("private peer handoff failed")
	}
	defer os.Remove(file)
	if _, err = f.Write(data); err != nil {
		f.Close()
		t.Fatal("private peer handoff failed")
	}
	if f.Close() != nil {
		t.Fatal("private peer handoff failed")
	}
	if os.Rename(file+".pending", file) != nil {
		t.Fatal("atomic peer publication failed")
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	deadline := time.NewTimer(15 * time.Minute)
	defer deadline.Stop()
	for {
		select {
		case <-ctx.Done():
			t.Fatal("peer context expired")
		case <-deadline.C:
			t.Fatal("peer consumer did not finish")
		case <-ticker.C:
			if _, err := os.Stat(filepath.Join(dir, "done")); err == nil {
				return
			}
		}
	}
}
