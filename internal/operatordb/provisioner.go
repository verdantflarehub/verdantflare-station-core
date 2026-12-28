package operatordb

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
)

type Provisioner struct {
	Pool      *pgxpool.Pool
	Secrets   SecretWriter
	Config    ConnConfig
	Namespace string
}

func (p *Provisioner) Provision(ctx context.Context, appID string) error {
	if p == nil || p.Pool == nil || p.Secrets == nil {
		return errors.New("operator database unavailable")
	}
	// Keep SET password_encryption and all SQL on the same connection; commit
	// before publishing credentials so the Secret never points to an absent role.
	tx, err := p.Pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(context.Background())
	writer := &deferredSecrets{SecretWriter: p.Secrets}
	if _, err = Provision(ctx, tx, writer, p.Config, p.Namespace, appID); err != nil {
		return err
	}
	if err = tx.Commit(ctx); err != nil {
		return err
	}
	if err = p.Secrets.UpsertSecret(ctx, p.Namespace, writer.name, writer.data); err != nil {
		return err
	}
	return p.verifyAccess(ctx, writer.data)
}

// Connect as the application. Roll back the probe even when verification succeeds.
func (p *Provisioner) verifyAccess(ctx context.Context, data map[string]string) error {
	cfg := p.Pool.Config().ConnConfig.Copy()
	cfg.User = data["PGUSER"]
	cfg.Password = data["PGPASSWORD"]
	cfg.Database = data["PGDATABASE"]
	conn, err := pgx.ConnectConfig(ctx, cfg)
	if err != nil {
		return errors.New("application database login failed")
	}
	defer conn.Close(context.Background())
	tx, err := conn.Begin(ctx)
	if err != nil {
		return errors.New("database probe unavailable")
	}
	defer tx.Rollback(context.Background())
	table := pgx.Identifier{data["PGSCHEMA"], "probe_" + uuid.NewString()}.Sanitize()
	if _, err = tx.Exec(ctx, "CREATE TABLE "+table+" (v int)"); err != nil {
		return errors.New("application schema create denied")
	}
	if _, err = tx.Exec(ctx, "INSERT INTO "+table+" VALUES (1)"); err != nil {
		return errors.New("application database write denied")
	}
	var v int
	if err = tx.QueryRow(ctx, "SELECT v FROM "+table).Scan(&v); err != nil || v != 1 {
		return errors.New("application database read failed")
	}
	return nil
}

// RevokeInTx commits the SQL role changes with the installation and its grant.
func (p *Provisioner) RevokeInTx(ctx context.Context, tx pgx.Tx, appID string, purge bool) error {
	if p == nil || p.Secrets == nil {
		return errors.New("operator database unavailable")
	}
	return Revoke(ctx, tx, p.Secrets, p.Namespace, appID, purge)
}

func (p *Provisioner) Revoke(ctx context.Context, appID string, purge bool) error {
	if p == nil || p.Pool == nil || p.Secrets == nil {
		return errors.New("operator database unavailable")
	}
	return Revoke(ctx, p.Pool, p.Secrets, p.Namespace, appID, purge)
}

type deferredSecrets struct {
	SecretWriter
	name string
	data map[string]string
}

func (s *deferredSecrets) UpsertSecret(_ context.Context, _, name string, data map[string]string) error {
	s.name = name
	s.data = data
	return nil
}
func (s *deferredSecrets) ReadPassword(ctx context.Context, ns, name string) (string, error) {
	if r, ok := s.SecretWriter.(interface {
		ReadPassword(context.Context, string, string) (string, error)
	}); ok {
		return r.ReadPassword(ctx, ns, name)
	}
	return "", nil
}

type KubernetesSecrets struct {
	client  *http.Client
	baseURL string
}
type credentialSecret struct {
	APIVersion string `json:"apiVersion"`
	Kind       string `json:"kind"`
	Metadata   struct {
		Name            string `json:"name"`
		Namespace       string `json:"namespace"`
		ResourceVersion string `json:"resourceVersion,omitempty"`
	} `json:"metadata"`
	Type       string            `json:"type"`
	Data       map[string][]byte `json:"data,omitempty"`
	StringData map[string]string `json:"stringData,omitempty"`
}

func NewKubernetesSecrets(path string) (*KubernetesSecrets, error) {
	var cfg *rest.Config
	var err error
	if path != "" {
		cfg, err = clientcmd.BuildConfigFromFlags("", path)
	} else {
		cfg, err = rest.InClusterConfig()
	}
	if err != nil {
		return nil, err
	}
	cfg.Timeout = 3 * time.Second
	client, err := rest.HTTPClientFor(cfg)
	if err != nil {
		return nil, err
	}
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &KubernetesSecrets{client: client, baseURL: strings.TrimRight(cfg.Host, "/")}, nil
}
func (s *KubernetesSecrets) request(ctx context.Context, method, ns, name string, body any) (credentialSecret, int, error) {
	var out credentialSecret
	var buf bytes.Buffer
	if body != nil {
		if err := json.NewEncoder(&buf).Encode(body); err != nil {
			return out, 0, err
		}
	}
	endpoint := s.baseURL + "/api/v1/namespaces/" + url.PathEscape(ns) + "/secrets"
	if name != "" {
		endpoint += "/" + url.PathEscape(name)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, &buf)
	if err != nil {
		return out, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client.Do(req)
	if err != nil {
		return out, 0, errors.New("Kubernetes Secret request unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		if method != "DELETE" {
			err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out)
		}
		return out, resp.StatusCode, err
	}
	if resp.StatusCode == 404 {
		return out, 404, nil
	}
	return out, resp.StatusCode, errors.New("Kubernetes Secret request rejected")
}
func (s *KubernetesSecrets) ReadPassword(ctx context.Context, ns, name string) (string, error) {
	v, _, err := s.request(ctx, "GET", ns, name, nil)
	return string(v.Data["PGPASSWORD"]), err
}
func (s *KubernetesSecrets) UpsertSecret(ctx context.Context, ns, name string, data map[string]string) error {
	old, code, err := s.request(ctx, "GET", ns, name, nil)
	if err != nil {
		return err
	}
	old.APIVersion = "v1"
	old.Kind = "Secret"
	old.Metadata.Name = name
	old.Metadata.Namespace = ns
	old.Type = "Opaque"
	old.StringData = data
	method, target := "PUT", name
	if code == 404 {
		method, target = "POST", ""
	}
	_, _, err = s.request(ctx, method, ns, target, old)
	return err
}
func (s *KubernetesSecrets) DeleteSecret(ctx context.Context, ns, name string) error {
	_, _, err := s.request(ctx, "DELETE", ns, name, nil)
	return err
}
