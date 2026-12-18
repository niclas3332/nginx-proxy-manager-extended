package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/danielgtaylor/huma/v2"

	"github.com/niclas3332/nginx-proxy-manager-extended/internal/authz"
	"github.com/niclas3332/nginx-proxy-manager-extended/internal/configdoc"
)

// rootHandler is the API's own handler and OpenAPI document. New sets them once after the router is built; the
// config export and import call REST operations through them in process.
type rootHandler struct {
	h    http.Handler
	oapi *huma.OpenAPI
}

// restOp is what an in-process call needs of one operation.
type restOp struct {
	method, path string
	pathParams   map[string]bool
	query        map[string]bool
	body         []string
	writeOnly    map[string]bool
}

// inProcessREST runs REST operations in process as the principal of the request ctx (the MCP pattern): every
// operation validates, writes and audits as if the caller had sent it, with the caller's address and base URL.
type inProcessREST struct {
	self  http.Handler
	ops   map[string]restOp
	outer *http.Request
}

// newInProcessREST returns the configdoc.REST of one export or import request (outer).
func newInProcessREST(self http.Handler, oapi *huma.OpenAPI, outer *http.Request) configdoc.REST {
	r := &inProcessREST{self: self, ops: map[string]restOp{}, outer: outer}
	for path, item := range oapi.Paths {
		for method, op := range map[string]*huma.Operation{http.MethodGet: item.Get, http.MethodPost: item.Post,
			http.MethodPut: item.Put, http.MethodPatch: item.Patch, http.MethodDelete: item.Delete} {
			if op == nil || op.OperationID == "" {
				continue
			}
			o := restOp{method: method, path: path, pathParams: map[string]bool{}, query: map[string]bool{}, writeOnly: map[string]bool{}}
			for _, p := range op.Parameters {
				switch p.In {
				case "path":
					o.pathParams[p.Name] = true
				case "query":
					o.query[p.Name] = true
				}
			}
			if op.RequestBody != nil {
				if mt := op.RequestBody.Content["application/json"]; mt != nil && mt.Schema != nil {
					s := mt.Schema
					if s.Ref != "" {
						s = oapi.Components.Schemas.SchemaFromRef(s.Ref)
					}
					if s != nil {
						for name, prop := range s.Properties {
							if name == "$schema" {
								continue
							}
							o.body = append(o.body, name)
							if prop != nil && prop.WriteOnly {
								o.writeOnly[name] = true
							}
						}
					}
				}
			}
			r.ops[op.OperationID] = o
		}
	}
	return r
}

func (r *inProcessREST) BodyFields(op string) ([]string, map[string]bool) {
	o := r.ops[op]
	return o.body, o.writeOnly
}

func (r *inProcessREST) Call(ctx context.Context, op string, params map[string]string, body, out any) error {
	o, ok := r.ops[op]
	if !ok {
		return fmt.Errorf("config: operation %q does not exist", op)
	}
	path, q := o.path, url.Values{}
	for name, v := range params {
		switch {
		case o.pathParams[name]:
			path = strings.ReplaceAll(path, "{"+name+"}", url.PathEscape(v))
		case o.query[name]:
			q.Set(name, v)
		case name == "dry_run":
			return configdoc.ErrNoDryRun
		default:
			return fmt.Errorf("config: operation %q has no parameter %q", op, name)
		}
	}
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	var rd io.Reader = http.NoBody
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return fmt.Errorf("config: encode the body of %s: %w", op, err)
		}
		rd = bytes.NewReader(b)
	}
	if p, ok := authz.FromContext(ctx); ok && p.Kind != "" {
		ctx = WithInProcessPrincipal(ctx, p)
	}
	ctx = WithBaseURL(ctx, BaseURL(ctx))
	req, err := http.NewRequestWithContext(ctx, o.method, path, rd)
	if err != nil {
		return fmt.Errorf("config: build the request of %s: %w", op, err)
	}
	req.Header.Set(csrfHeader, "1")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if r.outer != nil {
		req.RemoteAddr = r.outer.RemoteAddr
		if ua := r.outer.Header.Get("User-Agent"); ua != "" {
			req.Header.Set("User-Agent", ua)
		}
	}
	w := &bufferWriter{header: http.Header{}, status: http.StatusOK}
	r.self.ServeHTTP(w, req)
	raw := bytes.TrimSpace(w.body.Bytes())
	if w.status >= 200 && w.status < 300 {
		if out == nil || len(raw) == 0 {
			return nil
		}
		if err := json.Unmarshal(raw, out); err != nil {
			return fmt.Errorf("config: decode the answer of %s: %w", op, err)
		}
		return nil
	}
	var p Problem
	if err := json.Unmarshal(raw, &p); err != nil || p.Code == "" {
		return fmt.Errorf("config: %s answered HTTP %d without problem JSON", op, w.status)
	}
	detail := p.Detail
	var errs []string
	for _, e := range p.Errors {
		if e != nil {
			errs = append(errs, strings.TrimSpace(e.Message+" ("+e.Location+")"))
		}
	}
	if len(errs) > 0 {
		detail += ": " + strings.Join(errs, "; ")
	}
	return &configdoc.RESTError{Status: w.status, Code: p.Code, Detail: detail}
}

// bufferWriter is an in-memory http.ResponseWriter.
type bufferWriter struct {
	header http.Header
	status int
	wrote  bool
	body   bytes.Buffer
}

func (w *bufferWriter) Header() http.Header { return w.header }

func (w *bufferWriter) WriteHeader(status int) {
	if !w.wrote {
		w.status, w.wrote = status, true
	}
}

func (w *bufferWriter) Write(b []byte) (int, error) {
	w.wrote = true
	return w.body.Write(b)
}
