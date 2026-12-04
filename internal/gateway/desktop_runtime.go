package gateway

import (
	"bytes"
	"context"
	"crypto/x509"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
	"github.com/verdantflarehub/verdantflare-station-core/migrations"
)

type desktopControlConfig struct {
	Origin             string            `json:"origin"`
	BrowserOrigin      string            `json:"browser_origin"`
	Issuer             string            `json:"issuer"`
	RecipientClientRef string            `json:"recipient_client_ref"`
	CallbackRef        string            `json:"callback_ref"`
	Organizations      map[string]string `json:"organizations"`
	TLSFile            string            `json:"tls_file"`
	MemberLookupPath   string            `json:"member_lookup_path,omitempty"`
}
type desktopRuntimeConfig struct {
	SchemaVersion        int                  `json:"schema_version"`
	StationID            string               `json:"station_id"`
	PublicOrigin         string               `json:"public_origin"`
	StudioOrigin         string               `json:"studio_origin"`
	StudioCAFile         string               `json:"studio_ca_file"`
	StudioCredentialFile string               `json:"studio_credential_file"`
	Control              desktopControlConfig `json:"control"`
}

// Files are operator-controlled Secret/ConfigMap mounts, never request paths.
// Check before open too, so a misconfigured FIFO does not wait for a writer.
func desktopRuntimeRegular(path string) bool {
	if !filepath.IsAbs(path) {
		return false
	}
	info, err := os.Stat(path)
	return err == nil && info.Mode().IsRegular()
}
func desktopRuntimeRead(path string, limit int64) ([]byte, error) {
	if !desktopRuntimeRegular(path) {
		return nil, serviceidentity.ErrInvalid
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nil, serviceidentity.ErrInvalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(data)) > limit {
		return nil, serviceidentity.ErrInvalid
	}
	return data, nil
}
func loadDesktopRuntimeConfig(path, station string) (desktopRuntimeConfig, error) {
	var c desktopRuntimeConfig
	raw, err := desktopRuntimeRead(path, 64<<10)
	if err != nil || strictjson.Decode(bytes.NewReader(raw), 64<<10, &c) != nil || c.SchemaVersion != 1 ||
		!desktopRequestID(station) || c.StationID != station || !filepath.IsAbs(c.StudioCAFile) ||
		!filepath.IsAbs(c.StudioCredentialFile) || !filepath.IsAbs(c.Control.TLSFile) ||
		len(c.Control.Organizations) == 0 {
		return desktopRuntimeConfig{}, serviceidentity.ErrInvalid
	}
	return c, nil
}

func desktopControlProvider(c desktopRuntimeConfig) (*desktopoauth.ControlHandoffProvider, error) {
	material := desktopoauth.FileControlHandoffTLS(c.Control.TLSFile)
	if _, err := material(); err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	provider, err := desktopoauth.NewControlHandoffProvider(desktopoauth.ControlHandoffConfig{
		Origin: c.Control.Origin, BrowserOrigin: c.Control.BrowserOrigin, Issuer: c.Control.Issuer,
		RecipientClientRef: c.Control.RecipientClientRef, StationID: c.StationID, CallbackRef: c.Control.CallbackRef,
		Organizations: c.Control.Organizations, TLS: material,
	})
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	return provider, nil
}

// An absent member route preserves the existing unavailable-directory mode.
// No network request, registration or identity mutation occurs at startup.
func OpenDesktopBusinessDirectory(station, path string) (identity.BusinessDirectory, error) {
	c, err := loadDesktopRuntimeConfig(path, station)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	if c.Control.MemberLookupPath == "" {
		return nil, nil
	}
	provider, err := desktopControlProvider(c)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	directory, err := desktopoauth.NewControlMemberDirectory(provider, c.Control.MemberLookupPath)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	return directory, nil
}

// DesktopIdentityRuntime borrows the main process's checked pool and listener.
// It owns only its Core->Studio client; construction makes no external calls,
// enrollments, migrations, identity imports or successful test authorities.
type DesktopIdentityRuntime struct {
	handler http.Handler
	studio  *serviceidentity.Client
	closed  atomic.Bool
}

func OpenDesktopIdentityRuntime(ctx context.Context, pool *pgxpool.Pool, station, path string) (*DesktopIdentityRuntime, error) {
	if ctx == nil || ctx.Err() != nil || pool == nil {
		return nil, serviceidentity.ErrInvalid
	}
	c, err := loadDesktopRuntimeConfig(path, station)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	surface, err := desktopoauth.NewSurface(c.PublicOrigin)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	ca, err := desktopRuntimeRead(c.StudioCAFile, 128<<10)
	roots := x509.NewCertPool()
	if err != nil || !roots.AppendCertsFromPEM(ca) {
		return nil, serviceidentity.ErrInvalid
	}
	credentials := func() (string, string, error) {
		if !desktopRuntimeRegular(c.StudioCredentialFile) {
			return "", "", serviceidentity.ErrUnavailable
		}
		return serviceidentity.FileCredentials(c.StudioCredentialFile)()
	}
	if _, _, err := credentials(); err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	provider, err := desktopControlProvider(c)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	studio, err := serviceidentity.NewClient(c.StudioOrigin, "studio", roots, credentials)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	success := false
	defer func() {
		if !success {
			studio.CloseIdleConnections()
		}
	}()
	checkCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if migrations.CheckServing(checkCtx, pool, station) != nil {
		return nil, serviceidentity.ErrUnavailable
	}
	registry, err := serviceidentity.New(pool, station, "core")
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	registration, err := desktopoauth.NewRegistrationService(pool, station)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	revocation, err := desktopoauth.NewRevocationService(pool, station)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	const providerRef = "verdantflare-center"
	handoff, err := desktopoauth.NewBrowserHandoffService(pool, station, []desktopoauth.HandoffRegistration{{
		ProviderRef: providerRef, Issuer: c.Control.Issuer, RecipientClientRef: c.Control.RecipientClientRef,
		CallbackRef: c.Control.CallbackRef, Organizations: c.Control.Organizations, Client: provider,
	}})
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	sessions, err := desktopoauth.NewBrowserSessionService(pool, station, map[string]desktopoauth.BrowserProviderRegistration{
		providerRef: {Issuer: c.Control.Issuer, RecipientClientRef: c.Control.RecipientClientRef, Client: provider},
	})
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	connections, err := desktopoauth.NewConnectionClient(studio, station, surface)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	grants, err := desktopoauth.NewGrantService(pool, station, surface, sessions, connections)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	base, err := NewDesktopIdentityHandler(registry, registration, revocation, grants)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	browser, err := desktopoauth.NewBrowserServiceHandler(registry, handoff, sessions)
	if err != nil {
		return nil, serviceidentity.ErrInvalid
	}
	verification, err := desktopoauth.NewVerificationContextHTTPHandler(registry, grants)
	if err != nil || ctx.Err() != nil {
		return nil, serviceidentity.ErrInvalid
	}
	runtime := &DesktopIdentityRuntime{studio: studio, handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.RawPath != "" || r.URL.RawQuery != "" || r.URL.ForceQuery {
			http.NotFound(w, r)
			return
		}
		switch r.URL.Path {
		case "/internal/identity/business-browser/v1/begin", "/internal/identity/business-browser/v1/complete",
			"/internal/identity/business-browser/v1/resolve", "/internal/identity/business-browser/v1/revoke",
			"/internal/identity/business-browser/v1/native-context",
			"/internal/identity/business-browser/v1/cancel", "/internal/identity/business-browser/v1/recover":
			browser.ServeHTTP(w, r)
		case "/internal/identity/desktop-verifications/context/v1":
			verification.ServeHTTP(w, r)
		default:
			base.ServeHTTP(w, r)
		}
	})}
	success = true
	return runtime, nil
}

func (s *DesktopIdentityRuntime) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.closed.Load() || s.handler == nil {
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	s.handler.ServeHTTP(w, r)
}
func (s *DesktopIdentityRuntime) Close() {
	if s != nil && s.closed.CompareAndSwap(false, true) && s.studio != nil {
		s.studio.CloseIdleConnections()
	}
}
