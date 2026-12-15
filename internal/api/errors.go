package api

import (
	"net/http"

	"github.com/danielgtaylor/huma/v2"
)

// Problem is an RFC 9457 problem detail extended with a machine-readable
// code and a human-readable hint.
type Problem struct {
	huma.ErrorModel
	Code string `json:"code" example:"validation_failed" doc:"Machine-readable error code in snake_case"`
	Hint string `json:"hint,omitempty" example:"Check the request body against the schema." doc:"Human-readable next step"`
}

// Err builds a Problem that handlers can return.
func Err(status int, code, detail, hint string) error {
	return &Problem{
		ErrorModel: huma.ErrorModel{Status: status, Title: http.StatusText(status), Detail: detail},
		Code:       code,
		Hint:       hint,
	}
}

func init() {
	huma.NewError = func(status int, msg string, errs ...error) huma.StatusError {
		p := &Problem{
			ErrorModel: huma.ErrorModel{Status: status, Title: http.StatusText(status), Detail: msg},
			Code:       codeForStatus(status),
		}
		if status == http.StatusUnprocessableEntity {
			p.Hint = "Fix the fields listed in \"errors\" and send the request again."
		}
		if status == http.StatusRequestEntityTooLarge {
			p.Hint = "Send at most 1 MiB."
		}
		for _, e := range errs {
			if e == nil {
				continue
			}
			// Request bodies carry passwords and codes, so never echo submitted values.
			if d, ok := e.(huma.ErrorDetailer); ok {
				detail := *d.ErrorDetail()
				detail.Value = nil
				p.Errors = append(p.Errors, &detail)
				continue
			}
			p.Add(e)
		}
		return p
	}
}

func codeForStatus(status int) string {
	switch status {
	case http.StatusBadRequest:
		return "bad_request"
	case http.StatusUnauthorized:
		return "unauthenticated"
	case http.StatusForbidden:
		return "forbidden"
	case http.StatusNotFound:
		return "not_found"
	case http.StatusMethodNotAllowed:
		return "method_not_allowed"
	case http.StatusConflict:
		return "conflict"
	case http.StatusUnprocessableEntity:
		return "validation_failed"
	case http.StatusTooManyRequests:
		return "rate_limited"
	case http.StatusRequestEntityTooLarge:
		return "body_too_large"
	default:
		if status >= 500 {
			return "internal_error"
		}
		return "error"
	}
}
