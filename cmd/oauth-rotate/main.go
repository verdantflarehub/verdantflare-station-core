// Command oauth-rotate maintains only Studio's local MCP OAuth peer credential.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	si "github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
	"k8s.io/client-go/rest"
)

const active = "credentials.json"
const pending = "next.json"
const lifetime = 30 * 24 * time.Hour
const overlap = 9 * time.Minute

var invalid = errors.New("invalid rotation state")

type credential struct {
	ID     string `json:"key_id"`
	Secret string `json:"secret"`
}
type stage struct {
	Owner string     `json:"owner"`
	Next  credential `json:"next"`
}
type snapshot struct {
	Metadata struct {
		Version string `json:"resourceVersion"`
	} `json:"metadata"`
	Data map[string][]byte `json:"data"`
}
type record struct {
	start, end, now time.Time
}
type registry interface {
	lookup(context.Context, credential) (record, error)
	enroll(context.Context, credential, time.Time) error
}
type store interface {
	read(context.Context) (snapshot, error)
	patch(context.Context, string, map[string]any) error
}
type database struct {
	pool *pgxpool.Pool
	reg  *si.Registry
}

func routes() []si.Route {
	var out []si.Route
	for _, s := range strings.Fields("capabilities confirmation decision disconnect grants introspect register requests revoke token used") {
		out = append(out, si.Route{Method: "POST", Path: si.SiteOAuthRoot + s})
	}
	return out
}
func (db database) lookup(ctx context.Context, c credential) (record, error) {
	var r record
	var digest []byte
	var paths []string
	secret, err := si.DigestSecret(c.Secret)
	if err != nil || !strings.HasPrefix(c.ID, "studio-site-") {
		return r, invalid
	}
	err = db.pool.QueryRow(ctx, `SELECT not_before,expires_at,clock_timestamp(),token_hash,
 ARRAY(SELECT method||' '||route FROM station.identity_service_routes WHERE key_id=k.key_id)
 FROM station.identity_service_keys k WHERE key_id=$1 AND station_id=$2 AND caller_service='studio'
 AND target_service='core' AND revoked_at IS NULL`, c.ID, db.reg.StationID()).Scan(&r.start, &r.end, &r.now, &digest, &paths)
	if err != nil {
		return r, err
	}
	if subtle.ConstantTimeCompare(secret[:], digest) != 1 || len(paths) != len(routes()) {
		return r, invalid
	}
	for _, route := range routes() {
		if !slices.Contains(paths, route.Method+" "+route.Path) {
			return r, invalid
		}
	}
	return r, nil
}
func (db database) enroll(ctx context.Context, c credential, at time.Time) error {
	digest, err := si.DigestSecret(c.Secret)
	if err != nil {
		return invalid
	}
	return db.reg.Enroll(ctx, si.Enrollment{KeyID: c.ID, Digest: digest, NotBefore: at, ExpiresAt: at.Add(lifetime), Routes: routes()})
}
func fresh() (credential, error) {
	var buf [48]byte
	if _, err := rand.Read(buf[:]); err != nil {
		return credential{}, err
	}
	return credential{"studio-site-" + hex.EncodeToString(buf[:16]), si.SecretPrefix + base64.RawURLEncoding.EncodeToString(buf[16:])}, nil
}
func rotate(ctx context.Context, s store, db registry) (string, error) {
	state, err := s.read(ctx)
	if err != nil || state.Metadata.Version == "" {
		return "read", invalid
	}
	var current credential
	if strictjson.Decode(bytes.NewReader(state.Data[active]), 1024, &current) != nil {
		return "current", invalid
	}
	old, err := db.lookup(ctx, current)
	if err != nil || old.now.Before(old.start) {
		return "binding", invalid
	}
	raw, exists := state.Data[pending]
	if old.end.Sub(old.now) > 48*time.Hour {
		if exists {
			return "unexpected_candidate", invalid
		}
		return "healthy", nil
	}
	at := old.end.Add(-overlap)
	if !exists {
		if !old.now.Before(old.end) {
			return "expired", invalid
		}
		c, err := fresh()
		if err != nil {
			return "generate", err
		}
		raw, err = json.Marshal(stage{current.ID, c})
		if err != nil {
			return "encode", err
		}
		// Persist before enrollment. A lost response never strands a database key.
		if err = s.patch(ctx, state.Metadata.Version, map[string]any{pending: raw}); err != nil {
			return "stage", err
		}
		state, err = s.read(ctx)
		if err != nil || state.Metadata.Version == "" || !bytes.Equal(state.Data[pending], raw) {
			return "reload", invalid
		}
		var still credential
		if strictjson.Decode(bytes.NewReader(state.Data[active]), 1024, &still) != nil || still != current {
			return "superseded", invalid
		}
	}
	var next stage
	if strictjson.Decode(bytes.NewReader(raw), 2048, &next) != nil || next.Owner != current.ID || next.Next.ID == current.ID || !strings.HasPrefix(next.Next.ID, "studio-site-") {
		return "candidate", invalid
	}
	rec, err := db.lookup(ctx, next.Next)
	if errors.Is(err, pgx.ErrNoRows) && old.now.Before(old.end) {
		if err = db.enroll(ctx, next.Next, at); err != nil {
			return "enroll", err
		}
		rec, err = db.lookup(ctx, next.Next)
	}
	if err != nil || !rec.start.Equal(at) || !rec.end.Equal(at.Add(lifetime)) || !rec.now.Before(rec.end) {
		return "verify", invalid
	}
	if rec.now.Before(at) {
		return "prepared", nil
	}
	// Recheck the predecessor before switching. Never revive a revoked binding.
	check, err := db.lookup(ctx, current)
	if err != nil || !check.end.Equal(old.end) || check.now.Before(at) {
		return "recheck", invalid
	}
	data, err := json.Marshal(next.Next)
	if err != nil {
		return "encode", err
	}
	return "switch", s.patch(ctx, state.Metadata.Version, map[string]any{active: data, pending: nil})
}

type kube struct {
	client   *http.Client
	endpoint string
}

func (k kube) do(ctx context.Context, method string, body []byte) (snapshot, error) {
	var out snapshot
	req, err := http.NewRequestWithContext(ctx, method, k.endpoint, bytes.NewReader(body))
	if err != nil {
		return out, err
	}
	if method == "PATCH" {
		req.Header.Set("Content-Type", "application/merge-patch+json")
	}
	resp, err := k.client.Do(req)
	if err != nil {
		return out, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return out, invalid
	}
	err = json.NewDecoder(io.LimitReader(resp.Body, 128<<10)).Decode(&out)
	return out, err
}
func (k kube) read(ctx context.Context) (snapshot, error) { return k.do(ctx, "GET", nil) }
func (k kube) patch(ctx context.Context, version string, data map[string]any) error {
	body, err := json.Marshal(map[string]any{"metadata": map[string]string{"resourceVersion": version}, "data": data})
	if err != nil {
		return err
	}
	updated, err := k.do(ctx, "PATCH", body)
	if err != nil {
		return err
	}
	for key, value := range data {
		got, ok := updated.Data[key]
		if value == nil {
			if ok {
				return invalid
			}
		} else if !bytes.Equal(got, value.([]byte)) {
			return invalid
		}
	}
	return nil
}
func run(ctx context.Context) (string, error) {
	cfg, err := rest.InClusterConfig()
	if err != nil {
		return "cluster", err
	}
	client, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return "transport", err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	ns, err := os.ReadFile("/var/run/secrets/kubernetes.io/serviceaccount/namespace")
	if err != nil || len(ns) == 0 || strings.ContainsAny(string(ns), "/?#") {
		return "namespace", invalid
	}
	station := os.Getenv("STATION_ID")
	if _, err = uuid.Parse(station); err != nil || os.Getenv("STATION_DATABASE_URL") == "" {
		return "configuration", invalid
	}
	pool, err := pgxpool.New(ctx, os.Getenv("STATION_DATABASE_URL"))
	if err != nil {
		return "database", err
	}
	defer pool.Close()
	reg, err := si.New(pool, station, "core")
	if err != nil {
		return "registry", err
	}
	return rotate(ctx, kube{client, cfg.Host + "/api/v1/namespaces/" + string(ns) + "/secrets/studio-mcp-oauth-private"}, database{pool, reg})
}
func main() {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	result, err := run(ctx)
	cancel()
	if err != nil {
		fmt.Fprintln(os.Stderr, "rotation failed", result)
		os.Exit(1)
	}
	fmt.Println("rotation", result)
}
