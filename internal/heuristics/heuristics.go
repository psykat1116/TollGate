// Package heuristics combines weak signals into an anomaly score. Each
// signal is a regular expression with a weight; the score is the sum of the
// weights of the distinct signals found. It counts evidence; it is not a
// probability.
package heuristics

import (
	"fmt"
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Config is the "heuristics" section of the policy.
type Config struct {
	Threshold int      `json:"threshold"`
	Signals   []Signal `json:"signals"`
}

// Signal is one weighted pattern.
type Signal struct {
	ID      string `json:"id"`
	Pattern string `json:"pattern"`
	Weight  int    `json:"weight"`

	re *regexp.Regexp
}

// Compile prepares every signal's pattern. Call it once at startup.
func (c *Config) Compile() error {
	for i := range c.Signals {
		s := &c.Signals[i]
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return fmt.Errorf("signal %q: %w", s.ID, err)
		}
		s.re = re
	}
	return nil
}

// Score is one request's heuristic result. A new one is made per request, so
// diagnostics never carry over from an earlier request.
type Score struct {
	Total     int
	Fired     []string // signal IDs, each at most once, in policy order
	threshold int
}

// Evaluate searches each pattern within each input independently (so a
// match never spans inputs) and sums the weights of the distinct signals
// that fired. A signal counts once however many times or places it matches.
// It returns nil when heuristics are not configured.
func (c *Config) Evaluate(inputs []string) *Score {
	if c == nil {
		return nil
	}

	sc := &Score{threshold: c.Threshold}
	for _, s := range c.Signals {
		for _, in := range inputs {
			if s.re.MatchString(in) {
				sc.Total += s.Weight
				sc.Fired = append(sc.Fired, s.ID)
				break
			}
		}
	}
	return sc
}

// TotalOrZero returns the score, or 0 when heuristics are not configured.
func (sc *Score) TotalOrZero() int {
	if sc == nil {
		return 0
	}
	return sc.Total
}

// ReachesThreshold reports whether the score is at or above the policy's
// standalone threshold.
func (sc *Score) ReachesThreshold() bool {
	return sc != nil && sc.Total >= sc.threshold
}

// SetHeaders writes X-WAF-Score (always, when heuristics are configured) and
// X-WAF-Signals (only when a signal fired). A nil score writes nothing.
func (sc *Score) SetHeaders(h http.Header) {
	if sc == nil {
		return
	}
	h["X-WAF-Score"] = []string{strconv.Itoa(sc.Total)}
	if len(sc.Fired) > 0 {
		h["X-WAF-Signals"] = []string{strings.Join(sc.Fired, ",")}
	}
}
