package config

import (
	"github.com/google/uuid"
	"path/filepath"
	"testing"
	"time"
)

func TestConfig(t *testing.T) {
	for _, key := range []string{"STATION_DATABASE_URL", "STATION_ID", "STATION_LISTEN_ADDR", "STATION_BOOTSTRAP_TOKEN", "STATION_LOG_LEVEL", "STATION_SESSION_TTL", "STATION_CONTRACTS_MAJOR", "STATION_IDENTITY_LISTEN_ADDR", "STATION_IDENTITY_TLS_CERT_FILE", "STATION_IDENTITY_TLS_KEY_FILE", "STATION_DESKTOP_RUNTIME_CONFIG_FILE"} {
		t.Setenv(key, "")
	}
	t.Setenv("STATION_DATABASE_URL", "postgres://localhost/station")
	t.Setenv("STATION_ID", uuid.Must(uuid.NewV7()).String())
	c, err := Load()
	if err != nil || c.SessionTTL != 8*time.Hour || c.Listen != "127.0.0.1:5050" {
		t.Fatal("defaults invalid")
	}
	for _, tc := range []struct{ key, value string }{{"STATION_DATABASE_URL", "https://localhost/db"}, {"STATION_ID", uuid.NewString()}, {"STATION_LISTEN_ADDR", ":0"}, {"STATION_SESSION_TTL", "721h"}, {"STATION_BOOTSTRAP_TOKEN", "short"}, {"STATION_LOG_LEVEL", "trace"}, {"STATION_CONTRACTS_MAJOR", "2"}} {
		t.Run(tc.key, func(t *testing.T) {
			t.Setenv(tc.key, tc.value)
			if _, err := Load(); err == nil {
				t.Fatal("invalid setting accepted")
			}
		})
	}
}

func TestIdentityListenerRequiresExplicitSeparateTLS(t *testing.T) {
	for _, key := range []string{"STATION_LISTEN_ADDR", "STATION_BOOTSTRAP_TOKEN", "STATION_LOG_LEVEL", "STATION_SESSION_TTL", "STATION_CONTRACTS_MAJOR", "STATION_IDENTITY_LISTEN_ADDR", "STATION_IDENTITY_TLS_CERT_FILE", "STATION_IDENTITY_TLS_KEY_FILE", "STATION_DESKTOP_RUNTIME_CONFIG_FILE"} {
		t.Setenv(key, "")
	}
	t.Setenv("STATION_DATABASE_URL", "postgres://localhost/station")
	t.Setenv("STATION_ID", uuid.Must(uuid.NewV7()).String())
	if c, err := Load(); err != nil || c.IdentityListen != "" {
		t.Fatal("unconfigured identity listener enabled")
	}
	t.Setenv("STATION_IDENTITY_LISTEN_ADDR", "127.0.0.1:5051")
	if _, err := Load(); err == nil {
		t.Fatal("identity listener accepted absent TLS")
	}
	t.Setenv("STATION_IDENTITY_TLS_CERT_FILE", filepath.Join(t.TempDir(), "identity.crt"))
	t.Setenv("STATION_IDENTITY_TLS_KEY_FILE", filepath.Join(t.TempDir(), "identity.key"))
	if _, err := Load(); err != nil {
		t.Fatal("explicit TLS configuration refused", err)
	}
	for _, address := range []string{"127.0.0.1:5050", "0.0.0.0:5050", ":5051", "127.0.0.1:0", "127.0.0.1:05051"} {
		t.Setenv("STATION_IDENTITY_LISTEN_ADDR", address)
		if _, err := Load(); err == nil {
			t.Fatal("ambiguous or colliding identity listener accepted")
		}
	}
	t.Setenv("STATION_IDENTITY_LISTEN_ADDR", "127.0.0.1:5051")
	t.Setenv("STATION_IDENTITY_TLS_KEY_FILE", "relative.key")
	if _, err := Load(); err == nil {
		t.Fatal("relative private key reference accepted")
	}
}

func TestDesktopRuntimeRequiresExistingExplicitIdentityListener(t *testing.T) {
	for _, key := range []string{"STATION_LISTEN_ADDR", "STATION_BOOTSTRAP_TOKEN", "STATION_LOG_LEVEL", "STATION_SESSION_TTL", "STATION_CONTRACTS_MAJOR", "STATION_IDENTITY_LISTEN_ADDR", "STATION_IDENTITY_TLS_CERT_FILE", "STATION_IDENTITY_TLS_KEY_FILE", "STATION_DESKTOP_RUNTIME_CONFIG_FILE"} {
		t.Setenv(key, "")
	}
	t.Setenv("STATION_DATABASE_URL", "postgres://localhost/station")
	t.Setenv("STATION_ID", uuid.Must(uuid.NewV7()).String())
	runtimePath := filepath.Join(t.TempDir(), "desktop-runtime.json")
	t.Setenv("STATION_DESKTOP_RUNTIME_CONFIG_FILE", runtimePath)
	if _, err := Load(); err == nil {
		t.Fatal("desktop runtime configured without independent TLS listener")
	}
	t.Setenv("STATION_IDENTITY_LISTEN_ADDR", "127.0.0.1:5051")
	t.Setenv("STATION_IDENTITY_TLS_CERT_FILE", filepath.Join(t.TempDir(), "identity.crt"))
	t.Setenv("STATION_IDENTITY_TLS_KEY_FILE", filepath.Join(t.TempDir(), "identity.key"))
	if c, err := Load(); err != nil || c.DesktopRuntimeFile != runtimePath {
		t.Fatal("explicit desktop configuration refused")
	}
	t.Setenv("STATION_DESKTOP_RUNTIME_CONFIG_FILE", "relative.json")
	if _, err := Load(); err == nil {
		t.Fatal("relative desktop configuration accepted")
	}
}
