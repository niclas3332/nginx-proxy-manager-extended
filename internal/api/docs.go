package api

import "net/http"

// The API docs page replaces huma's: Swagger UI's "Try it out" needs the X-NPME-Request header on requests
// that change state (session cookie), and the init script is served from 'self' instead of inline.
const (
	docsCSP = "default-src 'none'; base-uri 'none'; connect-src 'self'; form-action 'none'; frame-ancestors 'none'; " +
		"img-src data:; script-src 'self' https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui-bundle.js; " +
		"style-src https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui.css"

	docsPage = `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <meta name="referrer" content="no-referrer">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>nginx-proxy-manager-extended API Reference</title>
    <link rel="stylesheet" href="https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui.css" crossorigin integrity="sha384-4c3vsE5f+trhFyHrFrLM1fFGUn531NIaC7dcqEWIJdoRQJ5CkJbSuSCwXLpaS1KF">
  </head>
  <body>
    <div id="swagger-ui"></div>
    <script src="https://unpkg.com/swagger-ui-dist@5.34.0/swagger-ui-bundle.js" crossorigin integrity="sha384-9Td7MKiIr2S83E1kZyyVi8KdJw/S8CpAvu0llLyMeg0xq/hDGiZJfVn0fV4llCmK"></script>
    <script src="/api/docs/init.js"></script>
  </body>
</html>
`

	// docsInit starts Swagger UI. The page and the API share one origin, so the session cookie is sent with
	// every request; requests that change state need the CSRF header the API checks for cookie requests.
	docsInit = `window.addEventListener('load', function () {
  window.ui = SwaggerUIBundle({
    url: '/api/v1/openapi.json',
    dom_id: '#swagger-ui',
    withCredentials: true,
    validatorUrl: 'none',
    requestInterceptor: function (req) {
      var method = (req.method || 'GET').toUpperCase();
      if (method === 'POST' || method === 'PUT' || method === 'PATCH' || method === 'DELETE') {
        req.headers = req.headers || {};
        req.headers['X-NPME-Request'] = '1';
      }
      return req;
    },
  });
});
`
)

// registerDocs adds the API docs page (GET /api/docs) and its init script (GET /api/docs/init.js).
func registerDocs(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/docs", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Security-Policy", docsCSP)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(docsPage))
	})
	mux.HandleFunc("GET /api/docs/init.js", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/javascript; charset=utf-8")
		_, _ = w.Write([]byte(docsInit))
	})
}
