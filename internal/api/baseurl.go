package api

import "context"

type baseURLKey struct{}

// WithBaseURL sets the address ("https://<host[:port]>") at which the client reached the admin API. The server
// sets it for the admin port; mcpserver.Call copies it into the requests of a tool call.
func WithBaseURL(ctx context.Context, base string) context.Context {
	return context.WithValue(ctx, baseURLKey{}, base)
}

// BaseURL is the address of the admin API as the client sees it: the origin of a request through the admin host
// first, then the value of WithBaseURL, else "" (no server middleware, e.g. the OpenAPI export).
func BaseURL(ctx context.Context) string {
	if rp, ok := adminRequestFrom(ctx); ok && rp.Origin != "" {
		return rp.Origin
	}
	base, _ := ctx.Value(baseURLKey{}).(string)
	return base
}
