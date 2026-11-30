package gateway

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"net/http"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/desktopoauth"
	"github.com/verdantflarehub/verdantflare-station-core/internal/serviceidentity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

const desktopLocatePath = "/internal/identity/desktop-credentials/locate/v1"
const contentCredentialResolvePath = "/internal/identity/content-credentials/resolve/v1"

func (h *DesktopGrantHandler) locate(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		http.Error(w, "Method not allowed", 405)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), time.Second)
	defer cancel()
	deadline, _ := ctx.Deadline()
	controller := http.NewResponseController(w)
	_ = controller.SetReadDeadline(deadline)
	_ = controller.SetWriteDeadline(deadline)
	peer, err := h.registry.Authenticate(ctx, r)
	if err != nil {
		status := 401
		if errors.Is(err, serviceidentity.ErrUnavailable) {
			status = 503
		}
		http.Error(w, "Service authentication failed", status)
		return
	}
	var in desktopoauth.CredentialLocation
	invalid := len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || len(r.Header.Values("Content-Encoding")) != 0
	if !invalid {
		invalid = strictjson.Decode(r.Body, 16<<10, &in) != nil
	}
	object := ""
	if !invalid && len(in.Token) > 0 && len(in.Token) <= 4096 {
		sum := sha256.Sum256([]byte(in.Token))
		object = "credential:" + hex.EncodeToString(sum[:])
	}
	if err = h.registry.Limit(ctx, peer, object); err != nil {
		desktopServiceFailure(w, err)
		return
	}
	if invalid {
		http.Error(w, "Invalid request", 400)
		return
	}
	var out any
	if r.URL.Path == contentCredentialResolvePath {
		out, err = h.service.ResolveContentCredential(ctx, in)
	} else {
		out, err = h.service.Locate(ctx, in)
	}
	if err != nil {
		status := 503
		var p *desktopoauth.ProtocolError
		if errors.As(err, &p) {
			status = 400
		}
		if errors.Is(err, desktopoauth.ErrGrantDenied) || errors.Is(err, desktopoauth.ErrConnectionDenied) {
			status = 401
		}
		http.Error(w, "Credential not accepted", status)
		return
	}
	reply(w, 200, out)
}
