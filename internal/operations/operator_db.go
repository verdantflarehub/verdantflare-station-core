package operations

import (
	"context"
	"errors"
)

type OperatorDatabase interface {
	Provision(context.Context, string) error
	Revoke(context.Context, string, bool) error
}

// This platform-controlled list cannot be extended by an application request.
func isOperatorApp(id string) bool {
	switch id {
	case "image-sr", "image-moss", "image-face-fusion", "photocraft", "speech-indextts2", "speech-cosyvoice3", "world-mirror", "world-3dgs", "world-dlss5", "music-minimax-music3", "music-ace-step", "music-uvr5", "music-rvc", "music-yue2", "video-lipsync", "video-minimax-h3-character-swap", "video-minimax-h3-motion-transfer", "video-engine-cluster", "tela":
		return true
	}
	return false
}
func (s *Service) prepareOperatorDatabase(ctx context.Context, appID, action string, purge bool) error {
	if !isOperatorApp(appID) {
		return nil
	}
	if action != "install" && action != "upgrade" && action != "delete" && action != "remove" {
		return nil
	}
	if s.OperatorDB == nil {
		return errors.New("operator database provisioner unavailable")
	}
	if action == "delete" || action == "remove" {
		return s.OperatorDB.Revoke(ctx, appID, purge)
	}
	return s.OperatorDB.Provision(ctx, appID)
}
