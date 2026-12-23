package proxy

import (
	"net/http"
	"testing"
)

func TestSanitizeHeaders(t *testing.T) {
	h := http.Header{
		"Connection":    {"X-Temporary", "x-other"}, // repeated, mixed case
		"connection":    {"X-Lower"},                // non-canonical key
		"X-Temporary":   {"1"},
		"X-Other":       {"1"},
		"X-Lower":       {"1"},
		"Keep-Alive":    {"timeout=5"},
		"Te":            {"trailers"},
		"Upgrade":       {"h2c"},
		"X-Waf-Match":   {"forged"},
		"x-waf-score":   {"99"},
		"Authorization": {"Bearer t"},
		"Content-Type":  {"application/json"},
		"X-Request-Id":  {"abc"},
	}
	sanitizeHeaders(h)

	for _, keep := range []string{"Authorization", "Content-Type", "X-Request-Id"} {
		if _, ok := h[keep]; !ok {
			t.Errorf("%s was removed", keep)
		}
	}
	if len(h) != 3 {
		t.Errorf("headers left = %v, want only the 3 application headers", h)
	}
}
