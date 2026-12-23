package proxy_test

// End-to-end tests: the real firewall runs in-process between the mock
// origin and the mock detector, all on httptest servers.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	mockdetector "tollgate/internal/mock/detector"
	"tollgate/internal/mock/origin"
	"tollgate/internal/policy"
	"tollgate/internal/proxy"
	"tollgate/internal/scenario"

	"tollgate/internal/detector"
)

const fullPolicy = "../../examples/policies/full.json"

// stack is one firewall with its origin and detector.
type stack struct {
	app      *origin.App
	detector *mockdetector.Server
	waf      *httptest.Server
}

func newStack(t *testing.T, policyFile string, mutate func(*policy.Policy)) *stack {
	t.Helper()
	pol, err := policy.Load(policyFile)
	if err != nil {
		t.Fatal(err)
	}
	if mutate != nil {
		mutate(pol)
	}

	app := origin.New()
	originSrv := httptest.NewServer(app)
	t.Cleanup(originSrv.Close)

	det := mockdetector.New(mockdetector.Behaviour{})
	detSrv := httptest.NewServer(det)
	t.Cleanup(detSrv.Close)

	originURL, _ := url.Parse(originSrv.URL)
	waf := httptest.NewServer(proxy.NewHandler(proxy.New(originURL, pol, detector.New(detSrv.URL))))
	t.Cleanup(waf.Close)

	return &stack{app: app, detector: det, waf: waf}
}

var client = &http.Client{
	Timeout:       5 * time.Second,
	CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
}

// do sends req and returns the response with its body read.
func do(t *testing.T, req *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body)
}

func TestScenarios(t *testing.T) {
	s := newStack(t, fullPolicy, nil)

	for _, sc := range scenario.All() {
		t.Run(sc.Name, func(t *testing.T) {
			before := s.app.Requests()
			req, err := sc.NewRequest(s.waf.URL)
			if err != nil {
				t.Fatal(err)
			}
			resp, body := do(t, req)
			forwarded := s.app.Requests() > before

			if resp.StatusCode != sc.WantStatus || resp.Header.Get("X-WAF-Match") != sc.WantRule || forwarded != sc.WantForwarded {
				t.Errorf("got %d %q forwarded=%v, want %d %q forwarded=%v (note: %s)\nbody: %s",
					resp.StatusCode, resp.Header.Get("X-WAF-Match"), forwarded,
					sc.WantStatus, sc.WantRule, sc.WantForwarded, sc.Note, body)
			}
			// Firewall errors never echo request content or origin secrets.
			if resp.StatusCode >= 400 && sc.WantRule != "" {
				if want := `{"error":{"rule":"` + sc.WantRule + `"}}`; body != want {
					t.Errorf("error body = %s, want %s", body, want)
				}
				if resp.Header.Get("X-Request-Id") != "" {
					t.Error("origin header leaked into a firewall error")
				}
			}
		})
	}
}

func TestProxyPreservesRequest(t *testing.T) {
	s := newStack(t, fullPolicy, nil)

	// Unusual whitespace and an escape: the origin must get these exact bytes.
	sent := `{ "a" : "` + scenario.JSONEscape("A") + `" }`
	req, _ := http.NewRequest(http.MethodPut, s.waf.URL+"/echo?q=tea+cup&x=%2F", strings.NewReader(sent))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer secret")
	req.Header.Set("Connection", "X-Temporary")
	req.Header.Set("X-Temporary", "1")
	req.Header.Set("X-WAF-Match", "forged")
	resp, body := do(t, req)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d: %s", resp.StatusCode, body)
	}

	var echo struct {
		Method, Path, Query, Host, Body string
		Headers                         map[string]string
	}
	if err := json.Unmarshal([]byte(body), &echo); err != nil {
		t.Fatal(err)
	}
	originHost := strings.TrimPrefix(s.waf.URL, "http://") // differs; just check it isn't the firewall's
	if echo.Method != "PUT" || echo.Path != "/echo" || echo.Query != "q=tea+cup&x=%2F" || echo.Host == originHost {
		t.Errorf("target not preserved: %+v", echo)
	}
	if echo.Body != sent {
		t.Errorf("body bytes changed: %q", echo.Body)
	}
	if echo.Headers["Authorization"] != "Bearer secret" {
		t.Error("Authorization was not forwarded")
	}
	for _, h := range []string{"X-Temporary", "X-Waf-Match", "Connection"} {
		if _, ok := echo.Headers[h]; ok {
			t.Errorf("%s reached the origin", h)
		}
	}
	if resp.Header.Get("X-Request-Id") != "demo-origin" {
		t.Error("origin response header not relayed")
	}
}

func TestDetectorReceivesInspectionInputs(t *testing.T) {
	s := newStack(t, fullPolicy, nil)
	req, _ := http.NewRequest(http.MethodGet, s.waf.URL+"/search?q=1%27+AND+SLEEP(5)%23", nil)
	req.Header.Set("Authorization", "Bearer secret")
	do(t, req)

	got := s.detector.LastInputs()
	if want := []string{"/search", "1' and sleep(5)#"}; strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("detector got %q, want %q", got, want)
	}
}

func TestLogModeForwardsAndReports(t *testing.T) {
	s := newStack(t, fullPolicy, func(p *policy.Policy) { p.Mode = policy.ModeLog })

	req, _ := http.NewRequest(http.MethodPost, s.waf.URL+"/preview", strings.NewReader("<script>alert(1)</script>"))
	req.Header.Set("Content-Type", "text/plain")
	resp, body := do(t, req)
	if resp.StatusCode != 200 || resp.Header.Get("X-WAF-Match") != "xss-script" || !strings.Contains(body, "<script>") {
		t.Errorf("log mode: got %d %q %s", resp.StatusCode, resp.Header.Get("X-WAF-Match"), body)
	}

	// Virtual patches and response checks stay enforced in log mode.
	req, _ = http.NewRequest(http.MethodPost, s.waf.URL+"/api/export", strings.NewReader(`{"fields":["password_hash"]}`))
	req.Header.Set("Content-Type", "application/json")
	if resp, _ := do(t, req); resp.StatusCode != 403 || resp.Header.Get("X-WAF-Match") != "export-fields" {
		t.Errorf("patch in log mode: got %d %q", resp.StatusCode, resp.Header.Get("X-WAF-Match"))
	}
	req, _ = http.NewRequest(http.MethodGet, s.waf.URL+"/debug", nil)
	if resp, _ := do(t, req); resp.StatusCode != 403 || resp.Header.Get("X-WAF-Match") != "response_leak" {
		t.Errorf("response leak in log mode: got %d %q", resp.StatusCode, resp.Header.Get("X-WAF-Match"))
	}
}

func TestDetectorOutageFailsOpen(t *testing.T) {
	s := newStack(t, fullPolicy, nil)
	s.detector.SetBehaviour(mockdetector.Behaviour{Fail: true})

	req, _ := http.NewRequest(http.MethodGet, s.waf.URL+"/search?q=tea+cup", nil)
	resp, _ := do(t, req)
	if resp.StatusCode != 200 || resp.Header.Get("X-WAF-Detector-Status") != "unavailable" || resp.Header.Get("X-WAF-ML-Score") != "" {
		t.Errorf("clean request during outage: got %d, headers %v", resp.StatusCode, resp.Header)
	}

	// The rules still apply, through the standalone heuristic threshold.
	req, _ = http.NewRequest(http.MethodGet, s.waf.URL+"/search?q=or+1%3D1+--", nil)
	if resp, _ := do(t, req); resp.Header.Get("X-WAF-Match") != "heuristic_score" {
		t.Errorf("attack during outage: got %d %q", resp.StatusCode, resp.Header.Get("X-WAF-Match"))
	}

	// A slow detector is cut off at the 200 ms deadline.
	s.detector.SetBehaviour(mockdetector.Behaviour{Delay: time.Second})
	start := time.Now()
	req, _ = http.NewRequest(http.MethodGet, s.waf.URL+"/search?q=tea", nil)
	resp, _ = do(t, req)
	if elapsed := time.Since(start); elapsed > 600*time.Millisecond || resp.Header.Get("X-WAF-Detector-Status") != "unavailable" {
		t.Errorf("slow detector: took %v, status %q", elapsed, resp.Header.Get("X-WAF-Detector-Status"))
	}
}

func TestOriginDown(t *testing.T) {
	pol, _ := policy.Load(fullPolicy)
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL, _ := url.Parse(dead.URL)
	dead.Close() // nothing listens there any more

	waf := httptest.NewServer(proxy.NewHandler(proxy.New(deadURL, pol, detector.New(""))))
	defer waf.Close()

	req, _ := http.NewRequest(http.MethodGet, waf.URL+"/search?q=tea", nil)
	resp, body := do(t, req)
	if resp.StatusCode != 502 || body != `{"error":{"rule":"origin_unavailable"}}` {
		t.Errorf("got %d %s", resp.StatusCode, body)
	}

	req, _ = http.NewRequest(http.MethodGet, waf.URL+"/health", nil)
	if resp, _ := do(t, req); resp.StatusCode != 200 {
		t.Errorf("/health with origin down: %d", resp.StatusCode)
	}
}
