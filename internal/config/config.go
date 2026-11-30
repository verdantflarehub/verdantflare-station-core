package config

import (
	"errors"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
)

type Config struct {
	DatabaseURL, StationID, Listen, BootstrapToken, LogLevel string
	SessionTTL                                               time.Duration
	IdentityListen, IdentityCertFile, IdentityKeyFile        string
	DesktopRuntimeFile                                       string
}

func Load() (Config, error) {
	c := Config{DatabaseURL: os.Getenv("STATION_DATABASE_URL"), StationID: os.Getenv("STATION_ID"), Listen: os.Getenv("STATION_LISTEN_ADDR"), BootstrapToken: os.Getenv("STATION_BOOTSTRAP_TOKEN"), LogLevel: os.Getenv("STATION_LOG_LEVEL"), SessionTTL: 8 * time.Hour}
	c.IdentityListen = os.Getenv("STATION_IDENTITY_LISTEN_ADDR")
	c.IdentityCertFile = os.Getenv("STATION_IDENTITY_TLS_CERT_FILE")
	c.IdentityKeyFile = os.Getenv("STATION_IDENTITY_TLS_KEY_FILE")
	c.DesktopRuntimeFile = os.Getenv("STATION_DESKTOP_RUNTIME_CONFIG_FILE")
	u, e := url.Parse(c.DatabaseURL)
	if e != nil || u.Host == "" || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return c, errors.New("STATION_DATABASE_URL must be a PostgreSQL URL")
	}
	id, e := uuid.Parse(c.StationID)
	if e != nil || id.Version() != 7 || id.String() != c.StationID {
		return c, errors.New("STATION_ID must be a lowercase UUIDv7")
	}
	if c.Listen == "" {
		c.Listen = "127.0.0.1:5050"
	}
	host, port, e := net.SplitHostPort(c.Listen)
	if e != nil || host == "" {
		return c, errors.New("STATION_LISTEN_ADDR must specify a host and port")
	}
	n, e := strconv.Atoi(port)
	if e != nil || n < 1 || n > 65535 {
		return c, errors.New("STATION_LISTEN_ADDR has an invalid port")
	}
	if c.IdentityListen != "" || c.IdentityCertFile != "" || c.IdentityKeyFile != "" {
		identityHost, identityPort, err := net.SplitHostPort(c.IdentityListen)
		identityNumber, parseErr := strconv.Atoi(identityPort)
		if err != nil || parseErr != nil || identityHost == "" || identityNumber < 1 || identityNumber > 65535 ||
			strconv.Itoa(identityNumber) != identityPort || identityNumber == n ||
			!filepath.IsAbs(c.IdentityCertFile) || !filepath.IsAbs(c.IdentityKeyFile) || c.IdentityCertFile == c.IdentityKeyFile {
			return c, errors.New("identity listener requires a distinct explicit address and absolute TLS certificate/key references")
		}
	}
	if c.DesktopRuntimeFile != "" && (c.IdentityListen == "" || !filepath.IsAbs(c.DesktopRuntimeFile)) {
		return c, errors.New("desktop runtime requires the identity TLS listener and an absolute configuration reference")
	}
	if v := os.Getenv("STATION_CONTRACTS_MAJOR"); v != "" && v != "1" {
		return c, errors.New("STATION_CONTRACTS_MAJOR must be 1")
	}
	if v := os.Getenv("STATION_SESSION_TTL"); v != "" {
		c.SessionTTL, e = time.ParseDuration(v)
		if e != nil || c.SessionTTL < time.Minute || c.SessionTTL > 30*24*time.Hour {
			return c, errors.New("STATION_SESSION_TTL must be between 1m and 720h")
		}
	}
	if c.BootstrapToken != "" && len(c.BootstrapToken) < 32 {
		return c, errors.New("STATION_BOOTSTRAP_TOKEN must contain at least 32 bytes")
	}
	if c.LogLevel == "" {
		c.LogLevel = "info"
	}
	if !strings.Contains("|debug|info|warn|error|", "|"+c.LogLevel+"|") {
		return c, errors.New("STATION_LOG_LEVEL is invalid")
	}
	return c, nil
}
