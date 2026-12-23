// Package proxy is the firewall itself: it receives client requests, runs
// them through the inspection pipeline, forwards allowed ones to the origin,
// and inspects the origin's response before releasing it.
package proxy

import (
	"bytes"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"tollgate/internal/decision"
	"tollgate/internal/detector"
	"tollgate/internal/inspect"
	"tollgate/internal/patch"
	"tollgate/internal/policy"
	"tollgate/internal/waferr"
)

// originTimeout keeps each forwarded request under the tester's 3 s deadline.
const originTimeout = 2500 * time.Millisecond

// Proxy forwards requests to one origin under one policy.
type Proxy struct {
	origin   *url.URL
	policy   *policy.Policy
	detector *detector.Client
	client   *http.Client
}

// New returns a proxy for origin, enforcing pol and asking det for ML scores.
func New(origin *url.URL, pol *policy.Policy, det *detector.Client) *Proxy {
	return &Proxy{
		origin:   origin,
		policy:   pol,
		detector: det,
		client: &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				DisableCompression:  true, // relay bodies byte-for-byte
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     30 * time.Second,
			},
			// Relay redirects to the client instead of following them.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Timeout: originTimeout,
		},
	}
}

// ServeHTTP runs one request through the pipeline:
//
//  1. read the body (size limit)          -> 413
//  2. build inspection inputs             -> 400 / 415
//  3. score: heuristics + ML detector
//  4. decide (denylist, then scores)      -> 403 in block mode
//  5. virtual patches                     -> 403, even in log mode
//  6. forward the original request
//  7. read and inspect the response       -> 502 / 403
//  8. relay the response + diagnostics
func (p *Proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// 1. The size check comes first and takes precedence over body errors.
	body, err := inspect.ReadBody(r, p.policy.MaxBodyBytes())
	if err != nil {
		writeWAFError(w, err, nil)
		return
	}

	// 2. Requests without a reliable decoded view (400), or with a body that
	// cannot be inspected (415), are rejected even in log mode, without
	// scoring or detection.
	inputs, err := inspect.Inputs(r, body, p.policy.InspectOptions())
	if err != nil {
		writeWAFError(w, err, nil)
		return
	}

	// 3. Score every inspected request. The diagnostics are reported even
	// when a denylist rule supplies the decision. The detector is called
	// exactly once per inspected request, rule match or not.
	diag := &diagnostics{heuristic: p.policy.Heuristics.Evaluate(inputs)}
	if p.policy.Classifier != nil {
		diag.ml = p.detector.Classify(r.Context(), inputs)
	}

	// 4. Routes are chosen by the once-decoded path, never the normalized view.
	matchedRule, matched := decision.Decide(decision.Input{
		Path:       r.URL.Path,
		Inputs:     inputs,
		Denylist:   p.policy.Denylist,
		Heuristic:  diag.heuristic,
		ML:         diag.ml,
		Classifier: p.policy.Classifier,
		Decisions:  p.policy.Decisions,
	})
	if matched && p.policy.Blocking() {
		writeError(w, http.StatusForbidden, matchedRule, diag)
		return
	}

	// 5. Virtual patches are enforced in log mode and during detector
	// outages, and replace any log-mode match.
	if patchID, failed := patch.FirstFailing(p.policy.VirtualPatches, r, body); failed {
		writeError(w, http.StatusForbidden, patchID, diag)
		return
	}

	// 6. Forward the original bytes.
	resp, err := p.forward(r, body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Upstream Error: %v\n", err)
		writeWAFError(w, waferr.OriginUnavailable, diag)
		return
	}
	defer resp.Body.Close()

	// 7. Buffer and inspect the whole response before releasing any origin
	// status, header or byte. Response denials apply in log mode too and
	// replace any log-mode match; request diagnostics are kept.
	respBody, err := p.policy.Response.Read(resp.Body)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Response withheld: %v\n", err)
		writeWAFError(w, err, diag)
		return
	}

	// 8. Relay.
	h := w.Header()
	copyResponseHeaders(h, resp.Header)
	if bodyAllowed(resp.StatusCode) {
		h.Set("Content-Length", strconv.Itoa(len(respBody)))
	}
	if matched { // log mode: relay the response but report the match
		setMatch(h, matchedRule)
	}
	diag.setHeaders(h)

	w.WriteHeader(resp.StatusCode)
	if bodyAllowed(resp.StatusCode) {
		w.Write(respBody)
	}
}

// forward sends a copy of r with the original body to the origin.
func (p *Proxy) forward(r *http.Request, body []byte) (*http.Response, error) {
	outReq, err := http.NewRequestWithContext(r.Context(), r.Method, p.upstreamURL(r), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}

	outReq.Header = r.Header.Clone()
	sanitizeHeaders(outReq.Header)
	outReq.Header.Del("Content-Length")
	outReq.ContentLength = int64(len(body))
	if len(body) == 0 {
		outReq.Body = http.NoBody
	}

	// Host is taken from the URL (origin host:port).
	outReq.Host = ""
	// Don't let Go inject its own User-Agent if the client sent none.
	if _, ok := outReq.Header["User-Agent"]; !ok {
		outReq.Header.Set("User-Agent", "")
	}

	return p.client.Do(outReq)
}

// upstreamURL appends the client's raw path and query to the origin URL.
func (p *Proxy) upstreamURL(r *http.Request) string {
	base := strings.TrimSuffix(p.origin.Scheme+"://"+p.origin.Host+p.origin.EscapedPath(), "/")
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}

	u := base + path
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		u += "?" + r.URL.RawQuery
	}
	return u
}

// copyResponseHeaders copies the origin's end-to-end headers into dst.
func copyResponseHeaders(dst, src http.Header) {
	for k, vs := range src {
		dst[k] = append([]string(nil), vs...)
	}
	sanitizeHeaders(dst)
	dst.Del("Content-Length") // recomputed from the body actually sent

	// Prevent net/http from adding headers the origin didn't send.
	if _, ok := dst["Content-Type"]; !ok {
		dst["Content-Type"] = nil
	}
	if _, ok := dst["Date"]; !ok {
		dst["Date"] = nil
	}
}

// bodyAllowed reports whether a response with this status may carry a body.
func bodyAllowed(status int) bool {
	return !(status >= 100 && status < 200) && status != http.StatusNoContent && status != http.StatusNotModified
}
