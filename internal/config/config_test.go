package config

import (
	"bytes"
	"encoding/base64"
	"github.com/google/uuid"
	"path/filepath"
	"strings"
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

func TestStationNameOptionalTrimmedAndValidated(t *testing.T) {
	for _, key := range []string{"STATION_LISTEN_ADDR", "STATION_BOOTSTRAP_TOKEN", "STATION_LOG_LEVEL", "STATION_SESSION_TTL", "STATION_CONTRACTS_MAJOR", "STATION_IDENTITY_LISTEN_ADDR", "STATION_IDENTITY_TLS_CERT_FILE", "STATION_IDENTITY_TLS_KEY_FILE", "STATION_DESKTOP_RUNTIME_CONFIG_FILE", "STATION_NAME"} {
		t.Setenv(key, "")
	}
	t.Setenv("STATION_DATABASE_URL", "postgres://localhost/station")
	t.Setenv("STATION_ID", uuid.Must(uuid.NewV7()).String())
	if c, err := Load(); err != nil || c.StationName != "" {
		t.Fatal("unset STATION_NAME must start with an empty fallback", err)
	}
	for value, want := range map[string]string{
		"  绿焰工作站  ":                   "绿焰工作站",
		"\tStudio Server\n":           "Studio Server",
		strings.Repeat("名", 64):       strings.Repeat("名", 64),
		"   ":                         "",
		" " + strings.Repeat("a", 64): strings.Repeat("a", 64),
	} {
		t.Setenv("STATION_NAME", value)
		c, err := Load()
		if err != nil || c.StationName != want {
			t.Fatalf("STATION_NAME %q => %q, %v; want %q", value, c.StationName, err, want)
		}
	}
	for _, value := range []string{strings.Repeat("名", 65), "bad\x01name", "bad\u0085name", "bad\x7fname", "in​visible\u009f"} {
		t.Setenv("STATION_NAME", value)
		if _, err := Load(); err == nil {
			t.Fatalf("invalid STATION_NAME %q accepted", value)
		}
	}
	if !ValidStationName("") || ValidStationName("\xff\xfe") || ValidStationName(" x") || ValidStationName("x ") || !ValidStationName("a b") {
		t.Fatal("ValidStationName boundary mismatch")
	}
}

func TestMCPCredentialEncryptionKeyOptionalAndValidated(t *testing.T) {
	for _, key := range []string{"STATION_LISTEN_ADDR", "STATION_BOOTSTRAP_TOKEN", "STATION_LOG_LEVEL", "STATION_SESSION_TTL", "STATION_CONTRACTS_MAJOR", "STATION_IDENTITY_LISTEN_ADDR", "STATION_IDENTITY_TLS_CERT_FILE", "STATION_IDENTITY_TLS_KEY_FILE", "STATION_DESKTOP_RUNTIME_CONFIG_FILE", "STATION_NAME", "STATION_MCP_CREDENTIAL_ENCRYPTION_KEY"} {
		t.Setenv(key, "")
	}
	t.Setenv("STATION_DATABASE_URL", "postgres://localhost/station")
	t.Setenv("STATION_ID", uuid.Must(uuid.NewV7()).String())
	if c, err := Load(); err != nil || len(c.MCPCredentialEncryptionKey) != 0 {
		t.Fatal("unset encryption key must allow startup with empty slice", err)
	}
	raw := bytes.Repeat([]byte{0x42}, 32)
	encoded := base64.StdEncoding.EncodeToString(raw)
	t.Setenv("STATION_MCP_CREDENTIAL_ENCRYPTION_KEY", encoded)
	c, err := Load()
	if err != nil || !bytes.Equal(c.MCPCredentialEncryptionKey, raw) {
		t.Fatal("valid 32-byte base64 key rejected", err)
	}
	for _, bad := range []string{
		"not-base64!!!",
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 31)),
		base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x11}, 33)),
		base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{0x3f}, 32)),
	} {
		t.Setenv("STATION_MCP_CREDENTIAL_ENCRYPTION_KEY", bad)
		if _, err := Load(); err == nil || strings.Contains(err.Error(), bad) {
			t.Fatalf("invalid key %q accepted or leaked in error: %v", bad, err)
		}
	}
}
