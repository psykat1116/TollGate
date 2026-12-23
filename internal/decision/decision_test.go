package decision

import (
	"testing"

	"tollgate/internal/detector"
	"tollgate/internal/heuristics"
)

var rules = []Rule{{ID: "sql-union", Term: "union select"}, {ID: "xss-script", Term: "<script"}}

func TestMatchDenylist(t *testing.T) {
	tests := []struct {
		inputs []string
		want   string
	}{
		{[]string{"<script", "union select"}, "sql-union"}, // policy order wins, not input order
		{[]string{"<SCRIPT"}, ""},                          // case-sensitive
		{[]string{"union", "select"}, ""},                  // no match across inputs
	}
	for _, tt := range tests {
		if got, _ := MatchDenylist(rules, tt.inputs); got != tt.want {
			t.Errorf("%q: got %q, want %q", tt.inputs, got, tt.want)
		}
	}
}

// heuristicScore builds a Score with the given total (threshold 5).
func heuristicScore(t *testing.T, total int) *heuristics.Score {
	t.Helper()
	c := &heuristics.Config{Threshold: 5, Signals: []heuristics.Signal{{ID: "w", Pattern: "x", Weight: total}}}
	if err := c.Compile(); err != nil {
		t.Fatal(err)
	}
	if total == 0 {
		return c.Evaluate(nil)
	}
	return c.Evaluate([]string{"x"})
}

func TestDecideWithRoutes(t *testing.T) {
	cfg := &Config{
		Default: Thresholds{MLHigh: 90, MLMedium: 60, HeuristicHigh: 5, HeuristicMedium: 3},
		Routes:  []Route{{Path: "/articles", Thresholds: Thresholds{MLHigh: 95, MLMedium: 80, HeuristicHigh: 8, HeuristicMedium: 5}}},
	}
	tests := []struct {
		path      string
		heuristic int
		ml        int
		want      string
	}{
		{"/search", 3, 70, "combined_scores"},
		{"/articles", 3, 70, ""},
		{"/articles/extra", 3, 70, "combined_scores"},
		{"/Articles", 3, 70, "combined_scores"},
		{"/articles", 0, 95, "ml_high"},
		{"/search", 5, 10, "heuristic_high"},
		{"/articles", 5, 10, ""},
		{"/search", 2, 60, ""}, // heuristic floor not met
		{"/search", 0, 77, ""}, // ML alone under ml_high
	}
	for _, tt := range tests {
		got, _ := Decide(Input{
			Path: tt.path, Heuristic: heuristicScore(t, tt.heuristic),
			ML: &detector.Result{OK: true, Score: tt.ml}, Decisions: cfg,
		})
		if got != tt.want {
			t.Errorf("%s h=%d ml=%d: got %q, want %q", tt.path, tt.heuristic, tt.ml, got, tt.want)
		}
	}
}

func TestDecideFallbacks(t *testing.T) {
	cfg := &Config{Default: Thresholds{MLHigh: 95, MLMedium: 80, HeuristicHigh: 8, HeuristicMedium: 5}}
	classifier := &detector.Classifier{Threshold: 70}

	// Detector down: route thresholds don't apply; the standalone heuristic
	// threshold (5) does.
	got, _ := Decide(Input{Heuristic: heuristicScore(t, 5), ML: &detector.Result{OK: false}, Decisions: cfg, Classifier: classifier})
	if got != "heuristic_score" {
		t.Errorf("detector down: got %q, want heuristic_score", got)
	}

	// No decisions section: standalone ML cutoff, inclusive.
	got, _ = Decide(Input{ML: &detector.Result{OK: true, Score: 70}, Classifier: classifier})
	if got != "ml_score" {
		t.Errorf("no decisions: got %q, want ml_score", got)
	}

	// Denylist always wins.
	got, _ = Decide(Input{Inputs: []string{"union select"}, Denylist: rules, ML: &detector.Result{OK: true, Score: 0}, Decisions: cfg})
	if got != "sql-union" {
		t.Errorf("denylist: got %q, want sql-union", got)
	}
}
