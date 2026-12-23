package proxy

import (
	"encoding/json"
	"net/http"
	"strconv"

	"tollgate/internal/detector"
	"tollgate/internal/heuristics"
	"tollgate/internal/waferr"
)

// diagnostics are one request's scoring results, reported on the
// client-facing response. Each part is nil when its feature is not
// configured; a nil *diagnostics (pre-inspection errors, /health) writes
// nothing.
type diagnostics struct {
	heuristic *heuristics.Score
	ml        *detector.Result
}

func (d *diagnostics) setHeaders(h http.Header) {
	if d == nil {
		return
	}
	d.heuristic.SetHeaders(h)
	d.ml.SetHeaders(h)
}

// writeError sends a firewall-generated error, {"error":{"rule":<id>}}, with
// a matching X-WAF-Match header. It discards any headers set so far, so it
// must be called before anything from the origin has been written. diag, if
// non-nil, adds the request's scoring diagnostics.
func writeError(w http.ResponseWriter, status int, ruleID string, diag *diagnostics) {
	body, _ := json.Marshal(map[string]any{"error": map[string]string{"rule": ruleID}})
	h := w.Header()
	clear(h)
	h.Set("Content-Type", "application/json")
	setMatch(h, ruleID)
	diag.setHeaders(h)
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(status)
	w.Write(body)
}

// writeWAFError reports err with its own status and rule; any other error
// counts as an invalid request.
func writeWAFError(w http.ResponseWriter, err error, diag *diagnostics) {
	e := waferr.From(err)
	writeError(w, e.Status, e.Rule, diag)
}
