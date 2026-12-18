package events

// OAuthClientAuthorized: an MCP client exchanged an approved authorization code for a new OAuth grant (P16b Ruling
// 23). Key = grant ID; a fact event without Resolve.
const OAuthClientAuthorized = "oauth.client_authorized"

func init() {
	Register(Type{
		ID: OAuthClientAuthorized, Name: "MCP client authorized", Severity: Warning,
		Description: "An MCP client connected with OAuth and got a new grant (a token on the Tokens page). Revoke it there if you did not approve it.",
		Fields:      []string{"client_name", "client_id", "client_kind", "redirect_host", "scopes", "expires_at"},
	})
}
