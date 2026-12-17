package serviceidentity

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
)

const SiteOAuthRoot = "/internal/identity/mcp-oauth/v1/"

func SiteOAuthSignature(secret, path string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte("studio\ncore\nPOST\n" + path + "\n"))
	mac.Write(body)
	return hex.EncodeToString(mac.Sum(nil))
}
