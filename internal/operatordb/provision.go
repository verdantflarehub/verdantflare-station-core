// Package operatordb provisions and revokes per-operator PostgreSQL schemas
// and least-privilege LOGIN roles per docs/design/app/operator/README.md §8 (A04/A05 slimmed).
package operatordb

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

const (
	DefaultConnectionLimit = 5
	PasswordRandomBytes    = 32
	MaxPGIdentifierBytes   = 63
)

var (
	// Market app_id allows only lowercase alphanumeric and hyphens; max 59 chars
	// so "app_" + appID fits PostgreSQL's 63-byte identifier limit with zero collisions.
	validAppIDPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,58}$`)
	ErrInvalidAppID   = errors.New("INVALID_OPERATOR_APP_ID")
)

// Execer abstracts pgxpool.Pool / pgx.Tx for unit testing and production DB calls.
type Execer interface {
	Exec(ctx context.Context, sql string, arguments ...any) (pgconn.CommandTag, error)
}

// SecretWriter manages the operator's K8s DB credential Secret in verdantflare-app.
type SecretWriter interface {
	UpsertSecret(ctx context.Context, namespace, name string, data map[string]string) error
	DeleteSecret(ctx context.Context, namespace, name string) error
}

// ConnConfig holds non-secret PostgreSQL connection coordinates for the Secret.
type ConnConfig struct {
	Host     string
	Port     string
	Database string
}

// ProvisionResult contains non-secret metadata about a provisioned operator DB.
type ProvisionResult struct {
	AppID      string
	Schema     string
	Role       string
	SecretName string
}

// SchemaAndRoleName derives the deterministic, readable, collision-free PostgreSQL
// identifier shared by both schema and role: "app_" + strings.ReplaceAll(appID, "-", "_").
func SchemaAndRoleName(appID string) (string, error) {
	if !validAppIDPattern.MatchString(appID) {
		return "", ErrInvalidAppID
	}
	ident := "app_" + strings.ReplaceAll(appID, "-", "_")
	if len(ident) > MaxPGIdentifierBytes {
		return "", ErrInvalidAppID
	}
	return ident, nil
}

// SecretNameForApp returns the controlled K8s Secret name for an operator app.
func SecretNameForApp(appID string) (string, error) {
	if !validAppIDPattern.MatchString(appID) {
		return "", ErrInvalidAppID
	}
	return appID + "-db-secret", nil
}

// GenerateStrongPassword returns a >=32-byte cryptographically random password
// suitable for scram-sha-256 authentication.
func GenerateStrongPassword() (string, error) {
	buf := make([]byte, PasswordRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func quoteIdent(ident string) string {
	return pgx.Identifier{ident}.Sanitize()
}

func quoteLiteral(val string) string {
	return "'" + strings.ReplaceAll(val, "'", "''") + "'"
}

// Provision idempotently creates (or reinstalls / resets password for) an operator app's
// isolated schema and single least-privilege LOGIN role, then writes its K8s Secret.
// Reinstalling after default remove automatically restores LOGIN with a fresh password.
func Provision(ctx context.Context, db Execer, secrets SecretWriter, cfg ConnConfig, namespace, appID string) (ProvisionResult, error) {
	ident, err := SchemaAndRoleName(appID)
	if err != nil {
		return ProvisionResult{}, err
	}
	secretName, err := SecretNameForApp(appID)
	if err != nil {
		return ProvisionResult{}, err
	}
	password := ""
	if reader, ok := secrets.(interface {
		ReadPassword(context.Context, string, string) (string, error)
	}); ok {
		password, err = reader.ReadPassword(ctx, namespace, secretName)
		if err != nil {
			return ProvisionResult{}, errors.New("read operator database secret failed")
		}
	}
	if password == "" {
		password, err = GenerateStrongPassword()
	}
	if err != nil {
		return ProvisionResult{}, fmt.Errorf("generate password: %w", err)
	}

	qIdent := quoteIdent(ident)
	qPass := quoteLiteral(password)
	qRoleLit := quoteLiteral(ident)

	statements := []string{
		`SET password_encryption = 'scram-sha-256'`,
		fmt.Sprintf(`DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN
    CREATE ROLE %s WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT %d PASSWORD %s;
  ELSE
    ALTER ROLE %s WITH LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS CONNECTION LIMIT %d PASSWORD %s;
  END IF;
END $$`, qRoleLit, qIdent, DefaultConnectionLimit, qPass, qIdent, DefaultConnectionLimit, qPass),
		fmt.Sprintf(`CREATE SCHEMA IF NOT EXISTS %s AUTHORIZATION %s`, qIdent, qIdent),
		fmt.Sprintf(`GRANT USAGE, CREATE ON SCHEMA %s TO %s`, qIdent, qIdent),
		fmt.Sprintf(`REVOKE ALL ON SCHEMA public FROM %s`, qIdent),
		fmt.Sprintf(`REVOKE ALL ON SCHEMA station FROM %s`, qIdent),
		fmt.Sprintf(`ALTER ROLE %s SET search_path = %s, pg_catalog`, qIdent, qIdent),
	}
	for _, stmt := range statements {
		if _, err := db.Exec(ctx, stmt); err != nil {
			return ProvisionResult{}, fmt.Errorf("provision operator db: %w", err)
		}
	}

	if secrets != nil {
		port := cfg.Port
		if port == "" {
			port = "5432"
		}
		err = secrets.UpsertSecret(ctx, namespace, secretName, map[string]string{
			"PGHOST":     cfg.Host,
			"PGPORT":     port,
			"PGDATABASE": cfg.Database,
			"PGUSER":     ident,
			"PGPASSWORD": password,
			"PGSCHEMA":   ident,
		})
		if err != nil {
			return ProvisionResult{}, fmt.Errorf("upsert operator db secret: %w", err)
		}
	}

	return ProvisionResult{
		AppID:      appID,
		Schema:     ident,
		Role:       ident,
		SecretName: secretName,
	}, nil
}

// Revoke implements D3 remove semantics:
//   - Always revokes LOGIN, terminates active sessions, and deletes the K8s Secret.
//   - When purgeData == false (default): preserves the schema for reinstall recovery.
//   - When purgeData == true: drops the bound schema, owned objects, and role (A05).
func Revoke(ctx context.Context, db Execer, secrets SecretWriter, namespace, appID string, purgeData bool) error {
	ident, err := SchemaAndRoleName(appID)
	if err != nil {
		return err
	}
	secretName, err := SecretNameForApp(appID)
	if err != nil {
		return err
	}
	if !strings.HasPrefix(ident, "app_") {
		return ErrInvalidAppID
	}

	qIdent := quoteIdent(ident)
	if _, err := db.Exec(ctx, fmt.Sprintf(`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN ALTER ROLE %s WITH NOLOGIN; END IF; END $$`, quoteLiteral(ident), qIdent)); err != nil {
		return fmt.Errorf("revoke login: %w", err)
	}
	if _, err := db.Exec(ctx, `SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = $1 AND pid <> pg_backend_pid()`, ident); err != nil {
		return fmt.Errorf("terminate sessions: %w", err)
	}
	if secrets != nil {
		if err := secrets.DeleteSecret(ctx, namespace, secretName); err != nil {
			return fmt.Errorf("delete operator db secret: %w", err)
		}
	}
	if purgeData {
		purgeStmts := []string{
			fmt.Sprintf(`DROP SCHEMA IF EXISTS %s CASCADE`, qIdent),
			fmt.Sprintf(`DO $$ BEGIN IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = %s) THEN DROP OWNED BY %s; DROP ROLE %s; END IF; END $$`, quoteLiteral(ident), qIdent, qIdent),
		}
		for _, stmt := range purgeStmts {
			if _, err := db.Exec(ctx, stmt); err != nil {
				return fmt.Errorf("purge operator db: %w", err)
			}
		}
	}
	return nil
}
