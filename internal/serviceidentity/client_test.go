package serviceidentity

import (
	"crypto/x509"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestServiceCredentialSourceRejectsAmbiguityAndReadsRotation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "service-secret.json")
	source := FileCredentials(path)
	if _, _, err := source(); !errors.Is(err, ErrUnavailable) {
		t.Fatal("missing service secret substituted")
	}
	for _, raw := range []string{
		`{"key_id":"old","secret":"` + fixtureSecret('a') + `","key_id":"new"}`,
		`{"key_id":"current","secret":"` + strings.Repeat("u", 43) + `"}`,
		`{"key_id":"current","secret":null}`,
		`{"key_id":"current","secret":"` + fixtureSecret('a') + `","organization_id":"other"}`,
		strings.Repeat(" ", 1024) + `{}`,
	} {
		if err := os.WriteFile(path, []byte(raw), 0600); err != nil {
			t.Fatal(err)
		}
		if _, _, err := source(); !errors.Is(err, ErrUnavailable) {
			t.Fatal("ambiguous or user service secret accepted")
		}
	}
	for _, id := range []string{"previous", "current"} {
		if err := os.WriteFile(path, []byte(`{"key_id":"`+id+`","secret":"`+fixtureSecret('b')+`"}`), 0600); err != nil {
			t.Fatal(err)
		}
		key, secret, err := source()
		if err != nil || key != id || secret != fixtureSecret('b') {
			t.Fatal("service credential source retained old file content", err)
		}
	}
}

func TestServiceClientRejectsUncontrolledURLsAndRoutes(t *testing.T) {
	var reads atomic.Int64
	source := func() (string, string, error) { reads.Add(1); return "current", fixtureSecret('a'), nil }
	for _, origin := range []string{"http://core.example.invalid", "https://user@core.example.invalid", "https://core.example.invalid/", "https://core.example.invalid?target=other", "https://core.example.invalid#fragment", "https://core.example.invalid/../other"} {
		if _, err := NewClient(origin, "core", x509.NewCertPool(), source); !errors.Is(err, ErrInvalid) {
			t.Fatal("uncontrolled service URL accepted")
		}
	}
	s, err := NewClient("https://core.example.invalid", "core", x509.NewCertPool(), source)
	if err != nil {
		t.Fatal(err)
	}
	defer s.CloseIdleConnections()
	if _, err := s.Call(t.Context(), "/identity/admin/business-members/v1", map[string]string{}); !errors.Is(err, ErrDenied) || reads.Load() != 0 {
		t.Fatal("service client sent credentials outside fixed route scope")
	}
	if _, err := s.Call(t.Context(), registrationRoute, nil); !errors.Is(err, ErrInvalid) || reads.Load() != 0 {
		t.Fatal("invalid service payload read a credential")
	}
}

// This test starts loopback TLS servers and must execute on 5090 dev.
func TestServiceTLSClientRefusesRedirectAndUntrustedCertificate(t *testing.T) {
	var destinationCalls atomic.Int64
	destination := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		destinationCalls.Add(1)
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"ok":true}`))
	}))
	destination.Config.ErrorLog = log.New(io.Discard, "", 0)
	destination.StartTLS()
	defer destination.Close()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, destination.URL+registrationRoute, http.StatusTemporaryRedirect)
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	defer server.Close()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	source := func() (string, string, error) { return "current", fixtureSecret('a'), nil }
	client, err := NewClient(server.URL, "core", roots, source)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	if _, err := client.Call(t.Context(), registrationRoute, map[string]string{}); !errors.Is(err, ErrUnavailable) || destinationCalls.Load() != 0 {
		t.Fatal("internal service redirect followed or credential forwarded", err)
	}
	untrusted, err := NewClient(destination.URL, "core", x509.NewCertPool(), source)
	if err != nil {
		t.Fatal(err)
	}
	defer untrusted.CloseIdleConnections()
	if _, err := untrusted.Call(t.Context(), registrationRoute, map[string]string{}); !errors.Is(err, ErrUnavailable) || destinationCalls.Load() != 0 {
		t.Fatal("untrusted service TLS certificate accepted", err)
	}
}
