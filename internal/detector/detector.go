// Package detector calls the external machine-learning detector. Each call
// has one 200 ms deadline and is never retried. Any failure makes the
// detector "unavailable", and the firewall falls back to its rules
// (fail-open).
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// Deadline bounds one whole detector call: connecting, sending, and reading
// the response headers and the complete body.
const Deadline = 200 * time.Millisecond

// maxReplyBytes caps how much of a detector reply is read.
const maxReplyBytes = 64 << 10

// Classifier is the "classifier" section of the policy.
type Classifier struct {
	Threshold int `json:"threshold"`
}

// Client calls <detector>/classify.
type Client struct {
	url  string // full /classify URL; empty if --detector was not given
	http *http.Client
}

// New returns a client for the detector at baseURL (may be empty).
func New(baseURL string) *Client {
	c := &Client{
		http: &http.Client{
			// Client.Timeout is one total deadline covering the connection,
			// headers and body read: trickled bytes do not extend it.
			Timeout: Deadline,
			Transport: &http.Transport{
				Proxy:               nil,
				DisableCompression:  true,
				MaxIdleConnsPerHost: 16,
				IdleConnTimeout:     30 * time.Second,
			},
			// Never follow redirects; a 3xx is just a non-200 failure.
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
	if baseURL != "" {
		c.url = strings.TrimSuffix(baseURL, "/") + "/classify"
	}
	return c
}

// Result is one request's detector outcome.
type Result struct {
	OK    bool
	Score int
}

// Classify sends the inspection inputs (and nothing from the client's HTTP
// headers or credentials) and returns the detector's score. Any transport
// failure, timeout, non-200 status or invalid reply gives an unavailable
// result.
func (c *Client) Classify(ctx context.Context, inputs []string) *Result {
	score, err := c.call(ctx, inputs)
	if err != nil {
		fmt.Fprintf(os.Stderr, "Detector unavailable: %v\n", err)
		return &Result{OK: false}
	}
	return &Result{OK: true, Score: score}
}

func (c *Client) call(ctx context.Context, inputs []string) (int, error) {
	if c.url == "" {
		return 0, errors.New("no --detector URL configured")
	}
	if inputs == nil {
		inputs = []string{}
	}
	payload, err := json.Marshal(map[string][]string{"inputs": inputs})
	if err != nil {
		return 0, err
	}

	// The context deadline mirrors Client.Timeout and also ends the call if
	// the client goes away.
	ctx, cancel := context.WithTimeout(ctx, Deadline)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(payload))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.http.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()

	// Read the complete body under the same deadline; a short body (fewer
	// bytes than Content-Length) is an error.
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxReplyBytes+1))
	if err != nil {
		return 0, err
	}
	if len(body) > maxReplyBytes {
		return 0, errors.New("detector reply too large")
	}
	if resp.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("detector status %d", resp.StatusCode)
	}
	return ParseScore(body)
}

// ParseScore accepts exactly one JSON object whose "score" is an integer in
// [0, 100]. Booleans, strings, fractions (including 92.0 and exponent
// forms), missing scores and out-of-range values are invalid.
func ParseScore(body []byte) (int, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	var obj map[string]json.RawMessage
	if err := dec.Decode(&obj); err != nil {
		return 0, err
	}
	if obj == nil { // the reply was JSON null
		return 0, errors.New("reply is not an object")
	}
	if _, err := dec.Token(); err != io.EOF {
		return 0, errors.New("trailing data after JSON object")
	}

	raw, ok := obj["score"]
	if !ok {
		return 0, errors.New("missing score")
	}
	score, err := strconv.Atoi(string(raw)) // only a plain JSON integer parses
	if err != nil {
		return 0, fmt.Errorf("score %s is not an integer", raw)
	}
	if score < 0 || score > 100 {
		return 0, fmt.Errorf("score %d out of range", score)
	}
	return score, nil
}

// SetHeaders writes X-WAF-Detector-Status and, on success, X-WAF-ML-Score.
// A nil result (no classifier configured) writes nothing.
func (r *Result) SetHeaders(h http.Header) {
	if r == nil {
		return
	}
	if !r.OK {
		h["X-WAF-Detector-Status"] = []string{"unavailable"}
		return
	}
	h["X-WAF-Detector-Status"] = []string{"ok"}
	h["X-WAF-ML-Score"] = []string{strconv.Itoa(r.Score)}
}
