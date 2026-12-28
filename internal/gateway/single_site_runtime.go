package gateway

import (
	"context"
	"github.com/verdantflarehub/verdantflare-station-core/internal/operations"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/verdantflarehub/verdantflare-station-core/internal/identity"
	"github.com/verdantflarehub/verdantflare-station-core/internal/strictjson"
)

// Optional single-site configuration is independent of desktop federation.
func OpenSiteService(ctx context.Context, svc *identity.Service, file string, next http.Handler, ops *operations.Service) (http.Handler, error) {
	if !filepath.IsAbs(file) {
		return nil, identity.Invalid
	}
	f, err := os.Open(file)
	if err != nil {
		return nil, identity.Invalid
	}
	defer f.Close()
	var c struct {
		Station     string   `json:"station_id"`
		Origin      string   `json:"public_origin"`
		Paths       []string `json:"resources"`
		Localhost   *bool    `json:"claude_localhost_loopback,omitempty"`
		WorkBuddy   bool     `json:"workbuddy_loopback"`
		Antigravity *bool    `json:"antigravity_local,omitempty"`
	}
	if strictjson.Decode(f, 16<<10, &c) != nil || c.Station != svc.StationID {
		return nil, identity.Invalid
	}
	h, err := newSiteService(svc, c.Origin, c.Paths, c.WorkBuddy, c.Antigravity != nil && *c.Antigravity, c.Localhost != nil && *c.Localhost, next)
	if err != nil {
		return nil, err
	}
	h.ops = ops
	go func() {
		ticker := time.NewTicker(time.Hour)
		defer ticker.Stop()
		for {
			clean, cancel := context.WithTimeout(ctx, 10*time.Second)
			err := h.oauth.Cleanup(clean)
			cancel()
			if err != nil && ctx.Err() == nil {
				slog.Warn("site_oauth_cleanup_failed")
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return h, nil
}
