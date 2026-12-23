// Package response inspects origin responses before anything from them is
// released to the client: it bounds their size and withholds responses that
// contain protected content (for example, a leaked internal key).
package response

import (
	"fmt"
	"io"
	"regexp"

	"tollgate/internal/jsonx"
	"tollgate/internal/waferr"
)

// Policy is the "response" section of the policy.
type Policy struct {
	MaxBytes     int64    `json:"max_bytes"` // 0 means no limit
	DenyPatterns []string `json:"deny_patterns"`

	denyRes []*regexp.Regexp
}

// Compile prepares the deny patterns. Call it once at startup.
func (p *Policy) Compile() error {
	for _, pat := range p.DenyPatterns {
		re, err := regexp.Compile(pat)
		if err != nil {
			return fmt.Errorf("response deny pattern %q: %w", pat, err)
		}
		p.denyRes = append(p.denyRes, re)
	}
	return nil
}

// Read buffers the complete origin body. With a size limit it reads at most
// MaxBytes+1 bytes: one extra byte reveals an oversized response. Checks run
// in this order:
//
//	too large             -> 502 response_too_large
//	truncated / read error -> 502 origin_unavailable
//	deny pattern matches   -> 403 response_leak
//
// A nil policy (no "response" section) only reads the body completely.
func (p *Policy) Read(body io.Reader) ([]byte, error) {
	if p == nil || p.MaxBytes <= 0 {
		b, err := io.ReadAll(body)
		if err != nil {
			return nil, waferr.OriginUnavailable
		}
		if p != nil && p.leaks(b) {
			return nil, waferr.ResponseLeak
		}
		return b, nil
	}

	b, err := io.ReadAll(io.LimitReader(body, p.MaxBytes+1))
	if int64(len(b)) > p.MaxBytes {
		return nil, waferr.ResponseTooLarge
	}
	if err != nil {
		return nil, waferr.OriginUnavailable
	}
	if p.leaks(b) {
		return nil, waferr.ResponseLeak
	}
	return b, nil
}

// leaks reports whether any deny pattern matches the body's protected
// representations:
//   - the raw text (Go's regexp treats each invalid UTF-8 byte as U+FFFD, so
//     nothing is altered), and
//   - when the body is valid JSON, every decoded string, including object
//     keys and every value of a duplicated key.
//
// Strings are checked one at a time, never joined, and nothing is normalized
// or otherwise decoded.
func (p *Policy) leaks(body []byte) bool {
	if len(p.denyRes) == 0 {
		return false
	}
	if p.matches(body) {
		return true
	}

	// Invalid JSON (NaN, malformed, trailing data) gets only the raw check.
	strs, ok := jsonx.AllStrings(body)
	if !ok {
		return false
	}
	for _, s := range strs {
		if p.matches([]byte(s)) {
			return true
		}
	}
	return false
}

func (p *Policy) matches(b []byte) bool {
	for _, re := range p.denyRes {
		if re.Match(b) {
			return true
		}
	}
	return false
}
