package heuristics

import (
	"net/http"
	"slices"
	"testing"
)

func testConfig(t *testing.T) *Config {
	t.Helper()
	c := &Config{Threshold: 5, Signals: []Signal{
		{ID: "sql-or", Pattern: `or[ \t\n\f\r]+1[ \t\n\f\r]*=[ \t\n\f\r]*1`, Weight: 3},
		{ID: "sql-comment", Pattern: `--`, Weight: 2},
	}}
	if err := c.Compile(); err != nil {
		t.Fatal(err)
	}
	return c
}

func TestEvaluate(t *testing.T) {
	c := testConfig(t)
	tests := []struct {
		name      string
		inputs    []string
		wantTotal int
		wantFired []string
		wantHit   bool
	}{
		{"one signal", []string{"or 1=1"}, 3, []string{"sql-or"}, false},
		{"two signals add up", []string{"or 1=1 --"}, 5, []string{"sql-or", "sql-comment"}, true},
		{"repeats count once", []string{"or 1=1 or 1=1"}, 3, []string{"sql-or"}, false},
		{"signals across inputs", []string{"or 1=1", "--"}, 5, []string{"sql-or", "sql-comment"}, true},
		{"no match across inputs", []string{"or 1", "=1"}, 0, nil, false},
		{"vertical tab is not whitespace", []string{"or\v1=1"}, 0, nil, false},
		{"clean", []string{"tea cup"}, 0, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := c.Evaluate(tt.inputs)
			if sc.Total != tt.wantTotal || !slices.Equal(sc.Fired, tt.wantFired) || sc.ReachesThreshold() != tt.wantHit {
				t.Errorf("got total=%d fired=%q hit=%v, want %d %q %v",
					sc.Total, sc.Fired, sc.ReachesThreshold(), tt.wantTotal, tt.wantFired, tt.wantHit)
			}
		})
	}
}

func TestNilConfigAndHeaders(t *testing.T) {
	var c *Config
	if sc := c.Evaluate([]string{"or 1=1 --"}); sc != nil {
		t.Fatal("nil config must give a nil score")
	}

	// SetHeaders writes the exact casing "X-WAF-Score", so read the map key
	// directly (Header.Get would look up the canonical "X-Waf-Score").
	h := http.Header{}
	testConfig(t).Evaluate([]string{"tea"}).SetHeaders(h)
	if got := h["X-WAF-Score"]; len(got) != 1 || got[0] != "0" {
		t.Errorf("X-WAF-Score = %q, want 0", got)
	}
	if _, ok := h["X-WAF-Signals"]; ok {
		t.Error("X-WAF-Signals should be absent when nothing fired")
	}
}
