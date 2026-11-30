package serviceidentity

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

type CredentialSource func() (keyID, secret string, err error)

// FileCredentials rereads a single controlled Secret mount for each request,
// so an atomic file rotation does not require caching or an old-key fallback.
// The file contents, file names and OS error messages are never returned.
func FileCredentials(path string) CredentialSource {
	return func() (string, string, error) {
		if !filepath.IsAbs(path) {
			return "", "", ErrUnavailable
		}
		file, err := os.Open(path)
		if err != nil {
			return "", "", ErrUnavailable
		}
		defer file.Close()
		if info, err := file.Stat(); err != nil || !info.Mode().IsRegular() {
			return "", "", ErrUnavailable
		}
		var value struct {
			KeyID  string `json:"key_id"`
			Secret string `json:"secret"`
		}
		if strictjson.Decode(file, 1024, &value) != nil || !keyIDPattern.MatchString(value.KeyID) {
			return "", "", ErrUnavailable
		}
		if _, err := DigestSecret(value.Secret); err != nil {
			return "", "", ErrUnavailable
		}
		return value.KeyID, value.Secret, nil
	}
}

// Client has one controlled HTTPS authority and one fixed target service.
// There are no per-request URLs, redirects, environment proxies or TLS bypass.
type Client struct {
	origin      string
	receiver    string
	credentials CredentialSource
	http        *http.Client
}

func (s *Client) Receiver() string { return s.receiver }

func NewClient(origin, receiver string, roots *x509.CertPool, credentials CredentialSource) (*Client, error) {
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Hostname() == "" || u.User != nil ||
		u.Path != "" || u.RawPath != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		strings.ContainsAny(origin, "\\% \t\r\n?#") || origin != "https://"+u.Host || roots == nil ||
		credentials == nil || (receiver != "core" && receiver != "studio") {
		return nil, ErrInvalid
	}
	transport := &http.Transport{
		// An internal service secret must never be forwarded through an
		// unrelated HTTPS_PROXY selected from the process environment.
		Proxy:               nil,
		DialContext:         (&net.Dialer{Timeout: time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:     &tls.Config{RootCAs: roots.Clone(), MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: time.Second, ResponseHeaderTimeout: time.Second,
		MaxIdleConns: 16, MaxIdleConnsPerHost: 8, IdleConnTimeout: 30 * time.Second,
		DisableCompression: true, ForceAttemptHTTP2: true,
	}
	return &Client{origin: origin, receiver: receiver, credentials: credentials,
		http: &http.Client{Transport: transport, Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}}}, nil
}

// Call returns bounded JSON for the domain consumer's exact response schema.
// Returned bytes may include OAuth secrets and must never be logged. A service
// response alone does not assert any user's identity or business permissions.
func (s *Client) Call(ctx context.Context, route string, payload any) ([]byte, error) {
	if !allowedRoute(s.receiver, Route{http.MethodPost, route}) {
		return nil, ErrDenied
	}
	data, err := json.Marshal(payload)
	if err != nil || len(data) > 16<<10 || len(data) == 0 || data[0] != '{' {
		return nil, ErrInvalid
	}
	keyID, secret, err := s.credentials()
	if err != nil || !keyIDPattern.MatchString(keyID) {
		return nil, ErrUnavailable
	}
	if _, err := DigestSecret(secret); err != nil {
		return nil, ErrUnavailable
	}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, s.origin+route, bytes.NewReader(data))
	if err != nil {
		return nil, ErrUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Authorization", "Bearer "+secret)
	r.Header.Set("X-Service-Key-Id", keyID)
	response, err := s.http.Do(r)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer response.Body.Close()
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		return nil, ErrDenied
	}
	if response.StatusCode == http.StatusTooManyRequests {
		return nil, ErrRateLimited
	}
	if response.StatusCode != http.StatusOK || response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
		len(response.Header.Values("Content-Type")) != 1 || response.Header.Get("Content-Type") != "application/json" ||
		len(response.Header.Values("Content-Encoding")) != 0 {
		return nil, ErrUnavailable
	}
	data, err = strictjson.ReadValue(response.Body, 16<<10)
	if err != nil || len(bytes.TrimSpace(data)) == 0 || bytes.TrimSpace(data)[0] != '{' {
		return nil, ErrUnavailable
	}
	return data, nil
}

func (s *Client) CloseIdleConnections() { s.http.CloseIdleConnections() }
