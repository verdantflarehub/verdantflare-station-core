package desktopoauth

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/verdantflarehub/verdantflare-station-core/internal/testdb"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

func registrationJSON(t *testing.T) []byte {
	t.Helper()
	raw, err := json.Marshal(ClientMetadata{Name: "WorkBuddy (unverified)", RedirectURIs: []string{redirect},
		GrantTypes: []string{"authorization_code", "refresh_token"}, ResponseTypes: []string{"code"}, AuthMethod: "none"})
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// These database fixtures prove service behavior, not WorkBuddy acceptance or
// the availability of a real provider, browser session or business permission.
func TestPersistentRegistrationIsAnonymousAndSharedRateLimited(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	service, err := NewRegistrationService(pool, station)
	if err != nil {
		t.Fatal(err)
	}
	secondReplica, err := NewRegistrationService(pool, station)
	if err != nil {
		t.Fatal(err)
	}
	raw := registrationJSON(t)
	key := strings.Repeat("a", 64)
	var wg sync.WaitGroup
	results := make(chan RegisteredClient, 6)
	failures := make(chan error, 6)
	for i := range 6 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			s := service
			if i%2 == 0 {
				s = secondReplica
			}
			r, err := s.Register(ctx, key, raw)
			results <- r
			failures <- err
		}()
	}
	wg.Wait()
	close(results)
	close(failures)
	var accepted, refused int
	for err := range failures {
		if err == nil {
			accepted++
		} else if errors.Is(err, ErrRateLimited) {
			refused++
		} else {
			t.Fatal("unexpected registration failure", err)
		}
	}
	if accepted != 5 || refused != 1 {
		t.Fatal("replicas did not share the source burst allowance", accepted, refused)
	}
	seen := map[string]bool{}
	for r := range results {
		if r.ClientID == "" {
			continue
		}
		if len(r.ClientID) != 43 || seen[r.ClientID] || r.ClientIssuedAt <= 0 || r.Scope != Scope || len(r.GrantTypes) != 1 || r.GrantTypes[0] != "authorization_code" || r.AuthMethod != "none" {
			t.Fatal("registered client was not unique public code-only metadata")
		}
		seen[r.ClientID] = true
		var ttl time.Duration
		var lifetime float64
		if err := pool.QueryRow(ctx, `SELECT EXTRACT(EPOCH FROM (expires_at-registered_at))::double precision
 FROM station.desktop_oauth_clients WHERE client_id=$1 AND station_id=$2`, r.ClientID, station).Scan(&lifetime); err != nil {
			t.Fatal(err)
		}
		ttl = time.Duration(lifetime) * time.Second
		if ttl != 24*time.Hour {
			t.Fatal("anonymous registration lifetime differs from the fixed profile")
		}
	}
	var clients, users, sessions, mappings int
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM station.desktop_oauth_clients),
 (SELECT count(*) FROM station.users),(SELECT count(*) FROM station.sessions),
 (SELECT count(*) FROM station.external_identity_mappings)`).Scan(&clients, &users, &sessions, &mappings); err != nil || clients != 5 || users != 0 || sessions != 0 || mappings != 0 {
		t.Fatal("anonymous registration created or modified identity state", err)
	}
	if _, err := secondReplica.Register(ctx, strings.Repeat("b", 64), raw); err != nil {
		t.Fatal("another authenticated source key incorrectly shared the per-source quota", err)
	}
	for _, invalid := range []string{"", "127.0.0.1", strings.Repeat("A", 64), strings.Repeat("g", 64)} {
		if _, err := service.Register(ctx, invalid, raw); err == nil {
			t.Fatal("uncontrolled source-rate-key format accepted")
		}
	}
}

func TestPersistentRegistrationRefusesProtocolIdentityAndAbuse(t *testing.T) {
	ctx := t.Context()
	pool := testdb.New(t)
	station := uuid.Must(uuid.NewV7()).String()
	if err := migrations.Apply(ctx, pool, station); err != nil {
		t.Fatal(err)
	}
	s, err := NewRegistrationService(pool, station)
	if err != nil {
		t.Fatal(err)
	}
	raw := registrationJSON(t)
	invalid := []byte(strings.TrimSuffix(string(raw), "}") + `,"connection_id":"someone-else"}`)
	key := strings.Repeat("c", 64)
	for range 5 {
		if _, err := s.Register(ctx, key, invalid); err == nil || errors.Is(err, ErrRateLimited) {
			t.Fatal("protocol failure did not consume exactly one full source allowance", err)
		}
	}
	if _, err := s.Register(ctx, key, raw); !errors.Is(err, ErrRateLimited) {
		t.Fatal("invalid registration attempts bypassed the shared source limiter", err)
	}
	var clients int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM station.desktop_oauth_clients").Scan(&clients); err != nil || clients != 0 {
		t.Fatal("invalid or rate-limited registration was persisted", err)
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := s.Register(canceled, strings.Repeat("d", 64), raw); err == nil {
		t.Fatal("canceled transaction registered a client")
	}
}

func TestPersistentRegistrationEnforcesStationQuotas(t *testing.T) {
	for _, mode := range []string{"hourly", "active", "expired"} {
		t.Run(mode, func(t *testing.T) {
			ctx := t.Context()
			pool := testdb.New(t)
			station := uuid.Must(uuid.NewV7()).String()
			if err := migrations.Apply(ctx, pool, station); err != nil {
				t.Fatal(err)
			}
			s, err := NewRegistrationService(pool, station)
			if err != nil {
				t.Fatal(err)
			}
			registered, expires := time.Now().UTC().Add(-30*time.Minute), time.Now().UTC().Add(-29*time.Minute)
			if mode == "active" {
				registered, expires = time.Now().UTC().Add(-2*time.Hour), time.Now().UTC().Add(22*time.Hour)
			}
			if mode == "expired" {
				registered, expires = time.Now().UTC().Add(-25*time.Hour), time.Now().UTC().Add(-time.Hour)
			}
			// Synthetic rows cover quota boundaries without issuing real clients
			// or making 1000 network requests. They never enter business storage.
			if _, err = pool.Exec(ctx, `INSERT INTO station.desktop_oauth_clients
 (client_id,station_id,client_name,redirect_uri,registered_at,expires_at)
 SELECT repeat('q',39)||lpad(i::text,4,'0'),$1,'quota fixture',$2,$3,$4
 FROM generate_series(1,1000) AS i`, station, redirect, registered, expires); err != nil {
				t.Fatal(err)
			}
			_, err = s.Register(ctx, strings.Repeat("e", 64), registrationJSON(t))
			if mode == "expired" {
				if err != nil {
					t.Fatal("expired registrations exhausted an active or hourly quota", err)
				}
			} else if !errors.Is(err, ErrRateLimited) {
				t.Fatal("Station registration quota not enforced", mode, err)
			}
		})
	}
}
