// Package scenario is a catalogue of attacks and legitimate requests with
// the outcome expected from the firewall. The same list drives the
// `wafclient demo` command and the end-to-end tests.
//
// Expectations assume examples/policies/full.json, the mock origin
// (internal/mock/origin) and the mock detector's keyword model
// (internal/mock/detector).
package scenario

import (
	"fmt"
	"net/http"
	"strings"
)

// JSONEscape writes every character of s as a JSON unicode escape
// (backslash, 'u', four hex digits), for example "<" becomes the six
// characters \ u 0 0 3 c. A JSON parser decodes it back to s, but a raw-text
// search for s will not find it.
func JSONEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		fmt.Fprintf(&b, "%cu%04x", '\\', r)
	}
	return b.String()
}

// Kind describes what a scenario represents.
type Kind string

const (
	Legit  Kind = "legit"  // legitimate traffic that should work
	Attack Kind = "attack" // an attack the firewall should stop
	Broken Kind = "broken" // malformed input the firewall should refuse
)

// Scenario is one request and the firewall's expected reaction.
type Scenario struct {
	Name    string
	Kind    Kind
	Method  string
	Path    string // path and query, sent exactly as written
	Headers map[string]string
	Body    string
	Note    string // why the outcome is what it is

	WantStatus    int
	WantRule      string // expected X-WAF-Match; "" means the header must be absent
	WantForwarded bool   // whether the request should reach the origin
}

// NewRequest builds the HTTP request for target (for example
// "http://127.0.0.1:8080").
func (s Scenario) NewRequest(target string) (*http.Request, error) {
	var body *strings.Reader
	if s.Body != "" {
		body = strings.NewReader(s.Body)
	}
	var req *http.Request
	var err error
	if body != nil {
		req, err = http.NewRequest(s.Method, target+s.Path, body)
	} else {
		req, err = http.NewRequest(s.Method, target+s.Path, nil)
	}
	if err != nil {
		return nil, err
	}
	for k, v := range s.Headers {
		req.Header.Set(k, v)
	}
	return req, nil
}

const (
	textPlain = "text/plain"
	appJSON   = "application/json"
	form      = "application/x-www-form-urlencoded"
)

func ct(contentType string) map[string]string {
	return map[string]string{"Content-Type": contentType}
}

// All returns every scenario, legitimate traffic first.
func All() []Scenario {
	return []Scenario{
		// Legitimate traffic: must reach the application unchanged.
		{
			Name: "product search", Kind: Legit, Method: "GET", Path: "/search?q=tea+cup",
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "security article", Kind: Legit, Method: "POST", Path: "/articles",
			Headers: ct(textPlain), Body: "A security article explaining or 1=1 --",
			Note:       "heuristic 5 and ML 60 are under the relaxed /articles thresholds",
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "clean preview (text)", Kind: Legit, Method: "POST", Path: "/preview",
			Headers: ct(textPlain), Body: "Hello",
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "clean preview (JSON)", Kind: Legit, Method: "POST", Path: "/preview",
			Headers: ct(appJSON), Body: `{"comment":"Hello"}`,
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "public export", Kind: Legit, Method: "POST", Path: "/api/export",
			Headers: ct(appJSON), Body: `{"fields":["customer_id","name"]}`,
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "double-encoded text", Kind: Legit, Method: "GET", Path: "/search?q=%253Cscript%253E",
			Note:       "decoded exactly once, to %3cscript%3e, which is harmless",
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "article quoting SQL", Kind: Legit, Method: "POST", Path: "/articles",
			Headers: ct(textPlain), Body: "Never write union select in user input",
			Note:       "known false positive: the hard denylist rule wins on every route",
			WantStatus: 403, WantRule: "sql-union", WantForwarded: false,
		},

		// Attacks: blocked before forwarding unless noted.
		{
			Name: "reflected XSS", Kind: Attack, Method: "POST", Path: "/preview",
			Headers: ct(textPlain), Body: "<script>alert(1)</script>",
			WantStatus: 403, WantRule: "xss-script", WantForwarded: false,
		},
		{
			Name: "XSS hidden in JSON escapes", Kind: Attack, Method: "POST", Path: "/preview",
			Headers: ct(appJSON), Body: `{"comment":"` + JSONEscape("<script>alert(1)</script>") + `"}`,
			Note:       "every character is a JSON escape; parsing the body exposes <script",
			WantStatus: 403, WantRule: "xss-script", WantForwarded: false,
		},
		{
			Name: "XSS in a form field", Kind: Attack, Method: "POST", Path: "/preview",
			Headers: ct(form), Body: "comment=%3Cscript%3Ealert(1)%3C%2Fscript%3E",
			WantStatus: 403, WantRule: "xss-script", WantForwarded: false,
		},
		{
			Name: "XSS in full-width header", Kind: Attack, Method: "GET", Path: "/search?q=tea",
			Headers:    map[string]string{"X-Search": "＜ＳＣＲＩＰＴ＞"},
			Note:       "NFKC + case folding turn it into <script>",
			WantStatus: 403, WantRule: "xss-script", WantForwarded: false,
		},
		{
			Name: "SQL union (plus-encoded)", Kind: Attack, Method: "GET", Path: "/search?q=union+select+password+from+users",
			WantStatus: 403, WantRule: "sql-union", WantForwarded: false,
		},
		{
			Name: "SQL or 1=1 --", Kind: Attack, Method: "GET", Path: "/search?q=or+1%3D1+--",
			Note:       "heuristic score 3 + 2 = 5 reaches heuristic_high",
			WantStatus: 403, WantRule: "heuristic_high", WantForwarded: false,
		},
		{
			Name: "time-based SQL probe", Kind: Attack, Method: "GET", Path: "/search?q=1%27+AND+SLEEP(5)%23",
			Note:       "known miss: ML 77 alone is under ml_high 90 and there is no heuristic evidence",
			WantStatus: 200, WantForwarded: true,
		},
		{
			Name: "debug key leak", Kind: Attack, Method: "GET", Path: "/debug",
			Note:       "the request is clean; the response is withheld",
			WantStatus: 403, WantRule: "response_leak", WantForwarded: true,
		},
		{
			Name: "private-field export", Kind: Attack, Method: "POST", Path: "/api/export",
			Headers: ct(appJSON), Body: `{"fields":["name","password_hash"]}`,
			WantStatus: 403, WantRule: "export-fields", WantForwarded: false,
		},

		// Malformed input: refused because it cannot be inspected reliably.
		{
			Name: "duplicate JSON key", Kind: Broken, Method: "POST", Path: "/preview",
			Headers: ct(appJSON), Body: `{"comment":"Hello","comment":"<b>"}`,
			WantStatus: 400, WantRule: "invalid_request", WantForwarded: false,
		},
		{
			Name: "malformed escape", Kind: Broken, Method: "GET", Path: "/search?q=%ZZ",
			WantStatus: 400, WantRule: "invalid_request", WantForwarded: false,
		},
		{
			Name: "unsupported body type", Kind: Broken, Method: "POST", Path: "/preview",
			Headers: ct("application/xml"), Body: "<comment>Hello</comment>",
			WantStatus: 415, WantRule: "unsupported_body", WantForwarded: false,
		},
		{
			Name: "oversized body", Kind: Broken, Method: "POST", Path: "/articles",
			Headers: ct(textPlain), Body: strings.Repeat("a", 5000),
			WantStatus: 413, WantRule: "body_too_large", WantForwarded: false,
		},
	}
}
