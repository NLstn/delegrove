package auth

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/nlstn/delegrove/backend/internal/broker"
	env "github.com/nlstn/delegrove/backend/internal/environment"
	"github.com/nlstn/delegrove/backend/internal/model"
)

// Connections are separate from OData. The same browser session/team/Origin
// middleware applies; no user can submit a vault path, destination, upstream
// identity, grant or owner/team override. Only write-only credential inputs.
func (s *Service) ConnectionHandler(b *broker.Broker) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /connections/{$}", func(w http.ResponseWriter, r *http.Request) {
		type listing struct {
			Enabled     bool                    `json:"enabled"`
			Connections []broker.ConnectionView `json:"connections"`
		}
		out := listing{Enabled: b != nil, Connections: []broker.ConnectionView{}}
		if b == nil {
			connectionResponse(w, out, nil)
			return
		}
		scope, _ := model.RequestScope(r.Context())
		var e error
		out.Connections, e = b.List(r.Context(), scope)
		connectionResponse(w, out, e)
	})
	mux.HandleFunc("PUT /connections/{name}", func(w http.ResponseWriter, r *http.Request) {
		if b == nil {
			connectionResponse(w, nil, broker.ErrUnavailable)
			return
		}
		type input struct {
			Revision   *int64 `json:"revision"`
			Credential string `json:"credential"`
		}
		p, e := env.DecodeStrict[input](http.MaxBytesReader(w, r.Body, 8192))
		if e != nil || p.Revision == nil || *p.Revision < 0 {
			connectionResponse(w, nil, broker.ErrInvalid)
			return
		}
		scope, _ := model.RequestScope(r.Context())
		out, e := b.Put(r.Context(), scope, r.PathValue("name"), *p.Revision, p.Credential)
		connectionResponse(w, out, e)
	})
	action := func(test bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if b == nil {
				connectionResponse(w, nil, broker.ErrUnavailable)
				return
			}
			type input struct {
				Revision *int64 `json:"revision"`
			}
			p, e := env.DecodeStrict[input](http.MaxBytesReader(w, r.Body, 1024))
			if e != nil || p.Revision == nil || *p.Revision <= 0 {
				connectionResponse(w, nil, broker.ErrInvalid)
				return
			}
			scope, _ := model.RequestScope(r.Context())
			var out broker.ConnectionView
			if test {
				out, e = b.Test(r.Context(), scope, r.PathValue("name"), *p.Revision)
			} else {
				out, e = b.Disconnect(r.Context(), scope, r.PathValue("name"), *p.Revision)
			}
			connectionResponse(w, out, e)
		}
	}
	mux.HandleFunc("POST /connections/{name}/test", action(true))
	mux.HandleFunc("POST /connections/{name}/disconnect", action(false))
	return s.Tasks(mux)
}
func connectionResponse(w http.ResponseWriter, v any, e error) {
	if e != nil {
		switch {
		case errors.Is(e, broker.ErrDenied):
			accessError(w, 403, "Connection access denied.")
		case errors.Is(e, broker.ErrInvalid):
			accessError(w, 400, "Invalid connection request.")
		case errors.Is(e, broker.ErrConflict):
			accessError(w, 409, "Connection changed. Refresh and retry.")
		case errors.Is(e, broker.ErrIdentity):
			accessError(w, 422, "Credential identity or audience could not be verified.")
		default:
			accessError(w, 503, "Connection service unavailable. No credential was returned.")
		}
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
