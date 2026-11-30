package desktopoauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const controlHandoffProviderRef = "verdantflare-center"

// ControlHandoffTLS is obtained afresh for every operation. It is controlled
// service configuration, never browser input, and must not be logged.
type ControlHandoffTLS struct {
	Roots                   *x509.CertPool
	Certificate             tls.Certificate
	ServerURI               string
	ServerCertificateSHA256 []string
}

type ControlHandoffTLSSource func() (ControlHandoffTLS, error)

// FileControlHandoffTLS reads one atomically replaceable Secret bundle. Errors
// deliberately discard OS, parser and TLS details which can contain secrets.
func FileControlHandoffTLS(path string) ControlHandoffTLSSource {
	return func() (ControlHandoffTLS, error) {
		var empty ControlHandoffTLS
		if !filepath.IsAbs(path) {
			return empty, ErrConnectionUnavailable
		}
		// Check before opening too: a misconfigured FIFO must not block a
		// service identity operation indefinitely waiting for a writer.
		if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() {
			return empty, ErrConnectionUnavailable
		}
		f, err := os.Open(path)
		if err != nil {
			return empty, ErrConnectionUnavailable
		}
		defer f.Close()
		if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
			return empty, ErrConnectionUnavailable
		}
		var bundle struct {
			CAPEM                   string   `json:"ca_pem"`
			CertificatePEM          string   `json:"certificate_pem"`
			PrivateKeyPEM           string   `json:"private_key_pem"`
			ServerURI               string   `json:"server_uri"`
			ServerCertificateSHA256 []string `json:"server_certificate_sha256"`
		}
		if strictjson.Decode(f, 128<<10, &bundle) != nil {
			return empty, ErrConnectionUnavailable
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM([]byte(bundle.CAPEM)) {
			return empty, ErrConnectionUnavailable
		}
		cert, err := tls.X509KeyPair([]byte(bundle.CertificatePEM), []byte(bundle.PrivateKeyPEM))
		if err != nil {
			return empty, ErrConnectionUnavailable
		}
		material := ControlHandoffTLS{roots, cert, bundle.ServerURI, bundle.ServerCertificateSHA256}
		if !validControlTLS(material) {
			return empty, ErrConnectionUnavailable
		}
		return material, nil
	}
}

type ControlHandoffConfig struct {
	Origin, BrowserOrigin, Issuer, RecipientClientRef, StationID, CallbackRef string
	Organizations                                                             map[string]string
	TLS                                                                       ControlHandoffTLSSource
}

// ControlHandoffProvider maps the actual Control v1 protocol into the existing
// intent/session domains. It never accepts an identity from a public caller.
type ControlHandoffProvider struct{ config ControlHandoffConfig }

var _ browserHandoffProvider = (*ControlHandoffProvider)(nil)

func controlHTTPSOrigin(value string) bool {
	u, err := url.Parse(value)
	return err == nil && u.Scheme == "https" && u.Host != "" && u.Hostname() != "" && u.User == nil &&
		u.Path == "" && u.RawPath == "" && u.RawQuery == "" && !u.ForceQuery && u.Fragment == "" && u.Opaque == "" &&
		value == "https://"+u.Host && !strings.ContainsAny(value, "\\% \t\r\n?#")
}

func validControlTLS(m ControlHandoffTLS) bool {
	u, err := url.Parse(m.ServerURI)
	if err != nil || u.Scheme != "spiffe" || u.Host == "" || u.Path == "" || u.User != nil ||
		u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.Opaque != "" ||
		m.Roots == nil || len(m.Certificate.Certificate) == 0 || m.Certificate.PrivateKey == nil ||
		len(m.ServerCertificateSHA256) == 0 {
		return false
	}
	seen := make(map[string]bool)
	for _, pin := range m.ServerCertificateSHA256 {
		raw, err := hex.DecodeString(pin)
		if err != nil || len(raw) != sha256.Size || hex.EncodeToString(raw) != pin || seen[pin] {
			return false
		}
		seen[pin] = true
	}
	return true
}

func NewControlHandoffProvider(config ControlHandoffConfig) (*ControlHandoffProvider, error) {
	if !controlHTTPSOrigin(config.Origin) || !controlHTTPSOrigin(config.BrowserOrigin) ||
		!opaqueValue(config.Issuer, 256) || !contextIdentifier.MatchString(config.RecipientClientRef) ||
		!connectionIDValid(config.StationID) || !contextIdentifier.MatchString(config.CallbackRef) || config.TLS == nil || len(config.Organizations) == 0 {
		return nil, invalid()
	}
	organizations := make(map[string]string, len(config.Organizations))
	for local, external := range config.Organizations {
		if !connectionIDValid(local) || !opaqueValue(external, 256) {
			return nil, invalid()
		}
		organizations[local] = external
	}
	config.Organizations = organizations
	return &ControlHandoffProvider{config}, nil
}

func (p *ControlHandoffProvider) accepts(a BrowserAuthentication) bool {
	c := p.config
	return a.ProviderRef == controlHandoffProviderRef && a.Issuer == c.Issuer &&
		a.RecipientClientRef == c.RecipientClientRef && a.StationID == c.StationID &&
		c.Organizations[a.LocalOrganizationID] != "" && c.Organizations[a.LocalOrganizationID] == a.ExternalOrganizationRef
}

func (p *ControlHandoffProvider) intentAllowed(in browserProviderIntent) bool {
	return p.accepts(BrowserAuthentication{ProviderRef: in.ProviderRef, Issuer: in.Issuer,
		RecipientClientRef: in.RecipientClientRef, StationID: in.StationID, LocalOrganizationID: in.LocalOrganizationID,
		ExternalOrganizationRef: in.ExternalOrganizationRef}) && in.CallbackRef == p.config.CallbackRef &&
		connectionIDValid(in.IntentID) && validBrowserSecret(in.Nonce) && len(in.NonceHash) == sha256.Size &&
		sha256.Sum256([]byte(in.Nonce)) == [32]byte(in.NonceHash) && !in.CreatedAt.IsZero() &&
		!in.CreatedAt.After(time.Now().Add(5*time.Second)) && in.ExpiresAt.After(time.Now()) &&
		in.ExpiresAt.After(in.CreatedAt) && !in.ExpiresAt.After(in.CreatedAt.Add(5*time.Minute))
}

// call uses a new TLS transport per operation so a rotated/revoked service
// registration cannot survive in an idle connection or resumed TLS session.
func (p *ControlHandoffProvider) call(ctx context.Context, route string, payload, result any, created bool) error {
	data, err := json.Marshal(payload)
	if err != nil || len(data) > 16<<10 {
		return ErrConnectionUnavailable
	}
	material, err := p.config.TLS()
	if err != nil || !validControlTLS(material) {
		return ErrConnectionUnavailable
	}
	pins := make(map[string]bool, len(material.ServerCertificateSHA256))
	for _, pin := range material.ServerCertificateSHA256 {
		pins[pin] = true
	}
	transport := &http.Transport{Proxy: nil, DisableCompression: true, DisableKeepAlives: true,
		DialContext: (&net.Dialer{Timeout: time.Second}).DialContext, TLSHandshakeTimeout: time.Second,
		ResponseHeaderTimeout: 4 * time.Second, MaxResponseHeaderBytes: 16 << 10,
		TLSClientConfig: &tls.Config{RootCAs: material.Roots.Clone(), MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{material.Certificate}, SessionTicketsDisabled: true,
			VerifyConnection: func(state tls.ConnectionState) error {
				if len(state.VerifiedChains) == 0 || len(state.PeerCertificates) == 0 || len(state.PeerCertificates[0].URIs) != 1 ||
					state.PeerCertificates[0].URIs[0].String() != material.ServerURI {
					return ErrConnectionUnavailable
				}
				digest := sha256.Sum256(state.PeerCertificates[0].Raw)
				if !pins[hex.EncodeToString(digest[:])] {
					return ErrConnectionUnavailable
				}
				return nil
			}}}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, p.config.Origin+route, bytes.NewReader(data))
	if err != nil {
		return ErrConnectionUnavailable
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set("Accept", "application/json")
	response, err := client.Do(r)
	if err != nil {
		return ErrConnectionUnavailable
	}
	defer response.Body.Close()
	switch response.StatusCode {
	case http.StatusUnauthorized, http.StatusForbidden, http.StatusNotFound, http.StatusConflict, http.StatusGone:
		return ErrGrantDenied
	}
	if response.StatusCode != http.StatusOK && !(created && response.StatusCode == http.StatusCreated) ||
		response.TLS == nil || !response.TLS.HandshakeComplete || len(response.TLS.VerifiedChains) == 0 ||
		len(response.Header.Values("Content-Type")) != 1 || len(response.Header.Values("Content-Encoding")) != 0 {
		return ErrConnectionUnavailable
	}
	rawContentType := response.Header.Get("Content-Type")
	contentType, params, err := mime.ParseMediaType(rawContentType)
	if err != nil || contentType != "application/json" || len(params) > 1 ||
		strings.Count(rawContentType, ";") != len(params) ||
		(len(params) == 1 && !strings.EqualFold(params["charset"], "utf-8")) ||
		strictjson.Decode(response.Body, 16<<10, result) != nil {
		return ErrConnectionUnavailable
	}
	return nil
}

type controlIntentWire struct {
	ProtocolVersion         int       `json:"protocol_version"`
	ProviderRef             string    `json:"provider_ref"`
	IntentID                string    `json:"intent_id"`
	RecipientClientRef      string    `json:"recipient_client_ref"`
	StationID               string    `json:"station_id"`
	LocalOrganizationRef    string    `json:"target_local_organization_ref"`
	ExternalOrganizationRef string    `json:"expected_external_organization_ref"`
	CallbackRef             string    `json:"callback_ref"`
	Nonce                   string    `json:"nonce"`
	CreatedAt               time.Time `json:"created_at"`
	ExpiresAt               time.Time `json:"expires_at"`
}

func (p *ControlHandoffProvider) RegisterIntent(ctx context.Context, in browserProviderIntent) (browserProviderRequest, error) {
	var empty browserProviderRequest
	if !p.intentAllowed(in) {
		return empty, ErrGrantDenied
	}
	request := controlIntentWire{1, in.ProviderRef, in.IntentID, in.RecipientClientRef, in.StationID,
		in.LocalOrganizationID, in.ExternalOrganizationRef, in.CallbackRef, in.Nonce, in.CreatedAt, in.ExpiresAt}
	var response struct {
		ProtocolVersion int       `json:"protocol_version"`
		RequestRef      string    `json:"request_ref"`
		ExpiresAt       time.Time `json:"expires_at"`
		BrowserURL      string    `json:"browser_url"`
	}
	if err := p.call(ctx, "/internal/agent-handoff/v1/intents", request, &response, true); err != nil {
		return empty, err
	}
	expected := p.config.BrowserOrigin + "/agent-handoff#request_ref=" + url.QueryEscape(response.RequestRef)
	if response.ProtocolVersion != 1 || !opaqueValue(response.RequestRef, 256) || response.BrowserURL != expected ||
		!response.ExpiresAt.After(time.Now()) || response.ExpiresAt.After(in.ExpiresAt) {
		return empty, ErrGrantDenied
	}
	return browserProviderRequest{response.RequestRef, response.ExpiresAt}, nil
}

type controlProofWire struct {
	ProtocolVersion         int       `json:"protocol_version"`
	Issuer                  string    `json:"issuer"`
	EventID                 string    `json:"event_id"`
	IntentID                string    `json:"intent_id"`
	ProviderRef             string    `json:"provider_ref"`
	RecipientClientRef      string    `json:"recipient_client_ref"`
	StationID               string    `json:"station_id"`
	LocalOrganizationRef    string    `json:"target_local_organization_ref"`
	SubjectRef              string    `json:"subject_ref"`
	CenterUserRef           string    `json:"center_user_ref"`
	ExternalOrganizationRef string    `json:"external_organization_ref"`
	Nonce                   string    `json:"nonce"`
	Active                  bool      `json:"active"`
	IssuedAt                time.Time `json:"issued_at"`
	ExpiresAt               time.Time `json:"expires_at"`
	LoginExpiresAt          time.Time `json:"login_expires_at"`
	CheckedAt               time.Time `json:"checked_at"`
	IdentityRevision        string    `json:"identity_revision"`
	AuthenticationRef       string    `json:"authentication_ref"`
	AuthenticationEpoch     string    `json:"authentication_epoch"`
}

func controlEpoch(value string) (int64, error) {
	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil || n < 1 || strconv.FormatInt(n, 10) != value {
		return 0, ErrGrantDenied
	}
	return n, nil
}

func (p *ControlHandoffProvider) ExchangeIntent(ctx context.Context, in browserProviderExchange) (browserHandoffProof, error) {
	var empty browserHandoffProof
	if !p.intentAllowed(in.browserProviderIntent) || !opaqueValue(in.RequestRef, 256) ||
		!opaqueValue(in.HandoffRef, 256) || !connectionIDValid(in.ExchangeID) {
		return empty, ErrGrantDenied
	}
	request := struct {
		ProtocolVersion    int    `json:"protocol_version"`
		ProviderRef        string `json:"provider_ref"`
		IntentID           string `json:"intent_id"`
		RequestRef         string `json:"request_ref"`
		HandoffRef         string `json:"handoff_ref"`
		RecipientClientRef string `json:"recipient_client_ref"`
		StationID          string `json:"station_id"`
		LocalOrgRef        string `json:"target_local_organization_ref"`
		Nonce              string `json:"nonce"`
		ExchangeID         string `json:"exchange_id"`
	}{1, in.ProviderRef, in.IntentID, in.RequestRef, in.HandoffRef, in.RecipientClientRef, in.StationID, in.LocalOrganizationID, in.Nonce, in.ExchangeID}
	var response controlProofWire
	started := time.Now()
	if err := p.call(ctx, "/internal/agent-handoff/v1/exchanges", request, &response, false); err != nil {
		return empty, err
	}
	epoch, err := controlEpoch(response.AuthenticationEpoch)
	if err != nil || response.ProtocolVersion != 1 {
		return empty, ErrGrantDenied
	}
	proof := browserHandoffProof{BrowserAuthentication: BrowserAuthentication{
		ProviderRef: response.ProviderRef, Issuer: response.Issuer, RecipientClientRef: response.RecipientClientRef,
		StationID: response.StationID, LocalOrganizationID: response.LocalOrganizationRef, SubjectRef: response.SubjectRef,
		CenterUserRef: response.CenterUserRef, ExternalOrganizationRef: response.ExternalOrganizationRef,
		AuthenticationRef: response.AuthenticationRef, AuthenticationEpoch: epoch, IdentityRevision: response.IdentityRevision},
		ProtocolVersion: "1", EventRef: response.EventID, IntentID: response.IntentID, Nonce: response.Nonce,
		Active: response.Active, IssuedAt: response.IssuedAt, ExpiresAt: response.ExpiresAt,
		LoginExpiresAt: response.LoginExpiresAt, CheckedAt: response.CheckedAt}
	if validateBrowserHandoffProof(in.browserHandoffBinding, proof, started, time.Now()) != nil {
		return empty, ErrGrantDenied
	}
	return proof, nil
}

func (p *ControlHandoffProvider) CheckAuthentication(ctx context.Context, in BrowserAuthentication) (BrowserAuthenticationStatus, error) {
	var empty BrowserAuthenticationStatus
	if !p.accepts(in) || in.AuthenticationEpoch < 1 || !opaqueValue(in.AuthenticationRef, 256) ||
		!opaqueValue(in.SubjectRef, 256) || !opaqueValue(in.CenterUserRef, 256) || !opaqueValue(in.IdentityRevision, 256) {
		return empty, ErrGrantDenied
	}
	request := struct {
		ProtocolVersion         int    `json:"protocol_version"`
		AuthenticationRef       string `json:"authentication_ref"`
		AuthenticationEpoch     string `json:"authentication_epoch"`
		SubjectRef              string `json:"subject_ref"`
		CenterUserRef           string `json:"center_user_ref"`
		ExternalOrganizationRef string `json:"external_organization_ref"`
		RecipientClientRef      string `json:"recipient_client_ref"`
		StationID               string `json:"station_id"`
	}{1, in.AuthenticationRef, strconv.FormatInt(in.AuthenticationEpoch, 10), in.SubjectRef, in.CenterUserRef,
		in.ExternalOrganizationRef, in.RecipientClientRef, in.StationID}
	var response struct {
		ProtocolVersion         int       `json:"protocol_version"`
		Active                  bool      `json:"active"`
		SubjectRef              string    `json:"subject_ref"`
		CenterUserRef           string    `json:"center_user_ref"`
		ExternalOrganizationRef string    `json:"external_organization_ref"`
		AuthenticationRef       string    `json:"authentication_ref"`
		AuthenticationEpoch     string    `json:"authentication_epoch"`
		IdentityRevision        string    `json:"identity_revision"`
		CheckedAt               time.Time `json:"checked_at"`
		LoginExpiresAt          time.Time `json:"login_expires_at"`
	}
	started := time.Now()
	if err := p.call(ctx, "/internal/agent-handoff/v1/authentications/check", request, &response, false); err != nil {
		return empty, err
	}
	epoch, err := controlEpoch(response.AuthenticationEpoch)
	now := time.Now()
	if err != nil || response.ProtocolVersion != 1 || !response.Active || response.SubjectRef != in.SubjectRef ||
		response.CenterUserRef != in.CenterUserRef || response.ExternalOrganizationRef != in.ExternalOrganizationRef ||
		response.AuthenticationRef != in.AuthenticationRef || epoch != in.AuthenticationEpoch ||
		!opaqueValue(response.IdentityRevision, 256) || response.CheckedAt.Before(started.Add(-5*time.Second)) ||
		response.CheckedAt.After(now.Add(5*time.Second)) || !response.LoginExpiresAt.After(now) {
		return empty, ErrGrantDenied
	}
	in.IdentityRevision = response.IdentityRevision
	return BrowserAuthenticationStatus{BrowserAuthentication: in, Active: true, CheckedAt: response.CheckedAt, LoginExpiresAt: response.LoginExpiresAt}, nil
}
