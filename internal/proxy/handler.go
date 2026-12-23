package proxy

import (
	"net/http"

	"tollgate/internal/waferr"
)

// NewHandler returns the firewall's top-level handler. /health is answered
// locally, so it works even when the origin is down; the supported methods
// go through p. A nil p (no --origin) answers origin_unavailable.
//
// A plain handler is used instead of http.ServeMux, which would redirect
// paths such as //search instead of passing them through unchanged.
func NewHandler(p *Proxy) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/health" {
			if r.Method != http.MethodGet {
				writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", nil)
				return
			}
			w.WriteHeader(http.StatusOK)
			return
		}

		switch r.Method {
		case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
		default:
			writeError(w, http.StatusMethodNotAllowed, "method_not_allowed", nil)
			return
		}
		if p == nil {
			writeWAFError(w, waferr.OriginUnavailable, nil)
			return
		}

		p.ServeHTTP(w, r)
	})
}
