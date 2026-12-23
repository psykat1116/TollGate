// Command wafclient sends requests through the firewall and shows its
// verdict.
//
// Usage:
//
//	wafclient send [flags] <path>     send one request and print the response
//	wafclient demo [flags]            run the scenario catalogue and check results
//
// Run "wafclient send -h" or "wafclient demo -h" for the flags.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"

	"tollgate/internal/mock/origin"
	"tollgate/internal/scenario"
)

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "send":
		err = send(os.Args[2:])
	case "demo":
		err = demo(os.Args[2:])
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage:
  wafclient send [-target URL] [-X METHOD] [-H "Name: value"]... [-type TYPE] [-d DATA | -d @FILE] <path>
  wafclient demo [-target URL] [-origin URL] [-v]`)
	os.Exit(2)
}

var httpClient = &http.Client{
	Timeout: 5 * time.Second,
	// Show redirects as they are, like the firewall does.
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// headerList collects repeated -H flags.
type headerList []string

func (h *headerList) String() string     { return strings.Join(*h, ", ") }
func (h *headerList) Set(v string) error { *h = append(*h, v); return nil }

// send performs one request, like a tiny curl, and prints status, headers
// (firewall diagnostics first) and body.
func send(args []string) error {
	fs := flag.NewFlagSet("send", flag.ExitOnError)
	target := fs.String("target", "http://127.0.0.1:8080", "Firewall base URL")
	method := fs.String("X", "", "HTTP method (default GET, or POST when -d is given)")
	data := fs.String("d", "", "Request body; @file reads it from a file")
	ctype := fs.String("type", "", "Content-Type of the body (default text/plain when -d is given)")
	var headers headerList
	fs.Var(&headers, "H", `Extra header "Name: value" (repeatable)`)
	fs.Parse(args)
	if fs.NArg() != 1 {
		return fmt.Errorf("send needs exactly one path, for example /search?q=tea+cup")
	}

	body := *data
	if strings.HasPrefix(body, "@") {
		b, err := os.ReadFile(body[1:])
		if err != nil {
			return err
		}
		body = string(b)
	}
	m := *method
	if m == "" {
		m = http.MethodGet
		if body != "" {
			m = http.MethodPost
		}
	}

	var reqBody io.Reader
	if body != "" {
		reqBody = strings.NewReader(body)
	}
	req, err := http.NewRequest(m, *target+fs.Arg(0), reqBody)
	if err != nil {
		return err
	}
	if body != "" {
		if *ctype == "" {
			*ctype = "text/plain"
		}
		req.Header.Set("Content-Type", *ctype)
	}
	for _, h := range headers {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			return fmt.Errorf("bad header %q, want \"Name: value\"", h)
		}
		req.Header.Add(strings.TrimSpace(name), strings.TrimSpace(value))
	}

	resp, err := httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return err
	}

	fmt.Printf("%s %s\n", resp.Proto, resp.Status)
	keys := make([]string, 0, len(resp.Header))
	for k := range resp.Header {
		keys = append(keys, k)
	}
	// Firewall diagnostics first, then the rest alphabetically.
	sort.Slice(keys, func(i, j int) bool {
		wi, wj := isWAF(keys[i]), isWAF(keys[j])
		if wi != wj {
			return wi
		}
		return keys[i] < keys[j]
	})
	for _, k := range keys {
		for _, v := range resp.Header[k] {
			fmt.Printf("%s: %s\n", k, v)
		}
	}
	fmt.Printf("\n%s\n", respBody)
	return nil
}

func isWAF(header string) bool { return strings.HasPrefix(strings.ToLower(header), "x-waf-") }

// demo runs every scenario against a running firewall and compares the
// outcome with the expectation. With -origin pointing at the mock origin it
// also checks whether each request reached the application.
func demo(args []string) error {
	fs := flag.NewFlagSet("demo", flag.ExitOnError)
	target := fs.String("target", "http://127.0.0.1:8080", "Firewall base URL")
	originURL := fs.String("origin", "http://127.0.0.1:8081", `Mock origin base URL, used to count forwarded requests ("" to skip)`)
	verbose := fs.Bool("v", false, "Also print the note explaining each expected outcome")
	fs.Parse(args)

	tw := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "RESULT\tKIND\tSCENARIO\tSTATUS\tX-WAF-MATCH\tSCORE\tML\tREACHED APP")

	failed := 0
	var details []string // printed under the table so columns stay narrow
	for _, s := range scenario.All() {
		before, haveCount := originCount(*originURL)

		req, err := s.NewRequest(*target)
		if err != nil {
			return err
		}
		resp, err := httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("%s: %w (is the firewall running at %s?)", s.Name, err, *target)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()

		after, _ := originCount(*originURL)
		reached := "?"
		forwardedOK := true
		if haveCount {
			forwarded := after > before
			reached = yesNo(forwarded)
			forwardedOK = forwarded == s.WantForwarded
		}

		rule := resp.Header.Get("X-WAF-Match")
		ok := resp.StatusCode == s.WantStatus && rule == s.WantRule && forwardedOK
		result := "PASS"
		if !ok {
			result = "FAIL"
			failed++
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%d\t%s\t%s\t%s\t%s\n", result, s.Kind, s.Name, resp.StatusCode,
			dash(rule), dash(resp.Header.Get("X-WAF-Score")), dash(resp.Header.Get("X-WAF-ML-Score")), reached)
		if !ok {
			details = append(details, fmt.Sprintf("FAIL %s: want %d %s, reached app: %s",
				s.Name, s.WantStatus, dash(s.WantRule), yesNo(s.WantForwarded)))
		}
		if *verbose && s.Note != "" {
			details = append(details, fmt.Sprintf("note %s: %s", s.Name, s.Note))
		}
	}
	tw.Flush()
	if len(details) > 0 {
		fmt.Println()
		for _, d := range details {
			fmt.Println(d)
		}
	}

	total := len(scenario.All())
	fmt.Printf("\n%d/%d scenarios behaved as expected\n", total-failed, total)
	if failed > 0 {
		return fmt.Errorf("%d scenario(s) failed", failed)
	}
	return nil
}

// originCount asks the mock origin how many requests it has received.
func originCount(base string) (int64, bool) {
	if base == "" {
		return 0, false
	}
	resp, err := httpClient.Get(base + origin.StatsPath)
	if err != nil {
		return 0, false
	}
	defer resp.Body.Close()
	var stats struct {
		Requests int64 `json:"requests"`
	}
	if json.NewDecoder(resp.Body).Decode(&stats) != nil {
		return 0, false
	}
	return stats.Requests, true
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}

func yesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}
