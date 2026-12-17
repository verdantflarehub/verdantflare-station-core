package identity

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestClaudeLoopback(t *testing.T) {
	o := SiteOAuth{workBuddy: true}
	const target = "http://localhost:57000/callback"
	if o.callbackClass(target) != "" {
		t.Fatal("default must be off")
	}
	o.localhost = true
	if o.callbackClass(target) == "" || o.callbackClass(target) != o.callbackClass("http://localhost:1/callback") || o.callbackClass(target) == o.callbackClass("http://127.0.0.1:57000/callback") {
		t.Fatal("incorrect class")
	}
	for _, s := range []string{target + "?", target + "#", target + "/", "http://localhost:01/callback", "http://localhost:0/callback", "http://localhost:65536/callback", "http://localhost:55/oauth/callback", "http://LOCALHOST:55/callback", "http://localhost.example:55/callback", "http://localhost:55/%63allback"} {
		if o.callbackClass(s) != "" {
			t.Fatal(s)
		}
	}
}
func TestNativeDisplayHints(t *testing.T) {
	const start = `{"client_name":"Claude Code","application_type":"native","grant_types":["authorization_code","refresh_token"],"response_types":["code"],"scope":"vf:mcp","token_endpoint_auth_method":"none","redirect_uris":["http://localhost:1234/callback"]`
	m, err := parseNativeMetadata([]byte(start + `,"logo_uri":"https://example.org/icon","software_version":"2.1.337","contacts":["test@example.org"]}`))
	raw, _ := json.Marshal(m)
	if err != nil || m.AuthMethod != "none" || strings.Contains(string(raw), "example.org") {
		t.Fatal("hint handling", err)
	}
	for _, s := range []string{`,"redirect_uris":[]}`, `,"token_endpoint_auth_method":"none"}`, `,"client_secret":"forbidden"}`, `,"logo_uri":123}`} {
		if _, e := parseNativeMetadata([]byte(start + s)); e == nil {
			t.Fatal("accepted invalid metadata")
		}
	}
}
