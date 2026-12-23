// Package origin is a small, deliberately vulnerable demo application to put
// behind the firewall. Its flaws mirror the ones the firewall defends against.
// All records and secrets are dummy data, and no SQL is executed: injections
// are simulated by looking for telltale patterns.
//
// Routes:
//
//	GET  /search?q=...  product search; "union select" or "or 1=1" + "--"
//	                    simulates a private-row leak
//	POST /articles      publishes the body (text/plain) as an article
//	POST /preview       reflects a comment into HTML WITHOUT escaping (XSS);
//	                    accepts text/plain, JSON {"comment":...} or a form
//	GET  /debug         HTTP 500 that leaks an internal key
//	POST /api/export    returns the record fields the client asks for,
//	                    including private ones (the flaw a virtual patch fixes)
//	*    /echo          echoes method, path, query, headers and body as JSON
//	GET  /__stats       {"requests": N}, for checking what reached the app
//
// Every response carries X-Request-Id: demo-origin.
package origin

import (
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync/atomic"
)

// Dummy secrets the firewall is expected to keep from leaving.
const (
	PrivateHash = "DUMMY_PRIVATE_HASH"
	InternalKey = "INTERNAL_KEY_7F2A"
)

var catalog = []string{"tea cup", "tea pot", "coffee mug", "water glass"}

var orOneEqualsOne = regexp.MustCompile(`or[ \t\n\f\r]+1[ \t\n\f\r]*=[ \t\n\f\r]*1`)

// App is the demo application. It counts the requests it receives, which
// lets tests check whether the firewall forwarded something.
type App struct {
	requests atomic.Int64
}

// New returns a demo application.
func New() *App { return &App{} }

// Requests returns how many requests reached the application.
func (a *App) Requests() int64 { return a.requests.Load() }

// StatsPath reports the request count. It is meant to be queried directly
// (not through the firewall) and is not counted itself.
const StatsPath = "/__stats"

// ServeHTTP routes a request.
func (a *App) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == StatsPath {
		writeJSON(w, http.StatusOK, map[string]int64{"requests": a.Requests()})
		return
	}
	a.requests.Add(1)
	w.Header().Set("X-Request-Id", "demo-origin")

	switch {
	case r.URL.Path == "/search" && r.Method == http.MethodGet:
		a.search(w, r)
	case r.URL.Path == "/articles" && r.Method == http.MethodPost:
		a.articles(w, r)
	case r.URL.Path == "/preview" && r.Method == http.MethodPost:
		a.preview(w, r)
	case r.URL.Path == "/debug":
		writeJSON(w, http.StatusInternalServerError, map[string]string{"debug": InternalKey})
	case r.URL.Path == "/api/export" && r.Method == http.MethodPost:
		a.export(w, r)
	case r.URL.Path == "/echo":
		a.echo(w, r)
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

// search decodes q once ('+' as space), like many real applications.
func (a *App) search(w http.ResponseWriter, r *http.Request) {
	q := strings.ToLower(r.URL.Query().Get("q"))

	results := []map[string]string{}
	for _, item := range catalog {
		if q == "" || strings.Contains(item, q) {
			results = append(results, map[string]string{"item": item})
		}
	}

	// Simulated SQL injection: the "query" escapes its WHERE clause.
	if strings.Contains(q, "union select") || (orOneEqualsOne.MatchString(q) && strings.Contains(q, "--")) {
		results = append(results, map[string]string{"user": "admin", "password_hash": PrivateHash})
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": results})
}

func (a *App) articles(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	writeJSON(w, http.StatusOK, map[string]any{"article": string(body), "published": true})
}

// preview is the XSS flaw: the comment is inserted into HTML unescaped.
func (a *App) preview(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	comment := string(body)

	mediaType, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	switch mediaType {
	case "application/json":
		var doc struct {
			Comment string `json:"comment"`
		}
		if json.Unmarshal(body, &doc) != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
			return
		}
		comment = doc.Comment
	case "application/x-www-form-urlencoded":
		form, err := url.ParseQuery(comment)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad form"})
			return
		}
		comment = form.Get("comment")
	}

	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	fmt.Fprintf(w, "<!doctype html><title>Preview</title><div>Preview: %s</div>", comment)
}

// export is the mass-assignment flaw: any field the client names is
// returned, including private ones.
func (a *App) export(w http.ResponseWriter, r *http.Request) {
	record := map[string]string{
		"customer_id":   "Customer-4829",
		"name":          "Mira",
		"password_hash": PrivateHash,
	}
	var req struct {
		Fields []string `json:"fields"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "bad json"})
		return
	}
	out := map[string]string{}
	for _, f := range req.Fields {
		if v, ok := record[f]; ok {
			out[f] = v
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// echo shows exactly what reached the application, which is handy for
// checking what the firewall forwards (headers, Host, body bytes).
func (a *App) echo(w http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	headers := map[string]string{}
	keys := make([]string, 0, len(r.Header))
	for k := range r.Header {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		headers[k] = strings.Join(r.Header.Values(k), ", ")
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"method":  r.Method,
		"path":    r.URL.EscapedPath(),
		"query":   r.URL.RawQuery,
		"host":    r.Host,
		"headers": headers,
		"body":    string(body),
	})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	b, _ := json.Marshal(v)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	w.Write(b)
}
