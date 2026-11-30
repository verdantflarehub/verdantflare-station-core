package desktopoauth

// Business profiles remain separate from the OAuth protocol scope vf:mcp.
func supportedConnectionScope(scope string) bool {
	return scope == "workbuddy-b01-v1" || scope == "workbuddy-b02-v1" || scope == "workbuddy-b03-v1"
}
