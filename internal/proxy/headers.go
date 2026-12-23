package proxy

import (
	"net/http"
	"strings"
)

// hopByHopHeaders apply to a single connection (RFC 9110 §7.6.1) and must
// not be forwarded. Stored lowercase for case-insensitive matching.
var hopByHopHeaders = []string{
	"connection",
	"keep-alive",
	"proxy-authenticate",
	"proxy-authorization",
	"te",
	"trailer",
	"transfer-encoding",
	"upgrade",
}

// wafHeaderPrefix marks headers reserved for the firewall's own diagnostics.
const wafHeaderPrefix = "x-waf-"

// sanitizeHeaders removes connection-specific headers (the fixed hop-by-hop
// list plus every name listed in any Connection header) and all reserved
// X-WAF-* headers. All matching is case-insensitive. It is applied to both
// forwarded requests and origin responses.
func sanitizeHeaders(h http.Header) {
	drop := make(map[string]bool, len(hopByHopHeaders))
	for _, name := range hopByHopHeaders {
		drop[name] = true
	}

	// Collect Connection values from every key that spells "Connection" in
	// any casing, and from repeated Connection headers.
	for key, values := range h {
		if !strings.EqualFold(key, "Connection") {
			continue
		}
		for _, v := range values {
			for name := range strings.SplitSeq(v, ",") {
				if name = strings.TrimSpace(name); name != "" {
					drop[strings.ToLower(name)] = true
				}
			}
		}
	}

	for key := range h {
		lower := strings.ToLower(key)
		if drop[lower] || strings.HasPrefix(lower, wafHeaderPrefix) {
			delete(h, key)
		}
	}
}

// setMatch sets X-WAF-Match with its exact casing on the wire.
func setMatch(h http.Header, ruleID string) {
	h["X-WAF-Match"] = []string{ruleID}
}
