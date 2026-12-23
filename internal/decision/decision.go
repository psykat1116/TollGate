// Package decision turns a request's evidence (denylist matches, heuristic
// score, ML score) into a verdict: the rule ID that blocks it, or nothing.
package decision

import (
	"strings"
	"tollgate/internal/detector"
	"tollgate/internal/heuristics"
)

// Rule is one denylist entry: a literal term to look for.
type Rule struct {
	ID   string `json:"id"`
	Term string `json:"term"`
}

// MatchDenylist returns the ID of the first rule, in policy order, whose term
// is a literal substring of any input. Inputs are checked independently, so
// a term never matches across their boundary.
func MatchDenylist(rules []Rule, inputs []string) (string, bool) {
	for _, r := range rules {
		for _, in := range inputs {
			if strings.Contains(in, r.Term) {
				return r.ID, true
			}
		}
	}

	return "", false
}

// Thresholds are the score cutoffs for one route (or the default). All
// comparisons are inclusive.
type Thresholds struct {
	MLHigh          int `json:"ml_high"`
	MLMedium        int `json:"ml_medium"`
	HeuristicHigh   int `json:"heuristic_high"`
	HeuristicMedium int `json:"heuristic_medium"`
}

// Route overrides the thresholds for one exact path.
type Route struct {
	Path string `json:"path"`
	Thresholds
}

// Config is the "decisions" section of the policy. It tunes score cutoffs
// per route but never exempts a request from denylist rules.
type Config struct {
	Default Thresholds `json:"default"`
	Routes  []Route    `json:"routes"`
}

// ForPath returns the first route whose path exactly equals the request path
// (percent-decoded once, case-sensitive, not normalized, no query), or the
// default thresholds.
func (c *Config) ForPath(path string) Thresholds {
	for _, rt := range c.Routes {
		if rt.Path == path {
			return rt.Thresholds
		}
	}
	return c.Default
}

// Decide applies the thresholds: either strong signal blocks on its own, and
// medium evidence blocks only when both signals agree.
func (t Thresholds) Decide(heuristicScore, mlScore int) (string, bool) {
	switch {
	case heuristicScore >= t.HeuristicHigh:
		return "heuristic_high", true
	case mlScore >= t.MLHigh:
		return "ml_high", true
	case mlScore >= t.MLMedium && heuristicScore >= t.HeuristicMedium:
		return "combined_scores", true
	}
	return "", false
}

// Input is everything Decide needs for one request. Optional parts are nil
// when their policy section is not configured.
type Input struct {
	Path   string   // once-decoded request path (for route matching)
	Inputs []string // inspection inputs

	Denylist   []Rule
	Heuristic  *heuristics.Score
	ML         *detector.Result
	Classifier *detector.Classifier
	Decisions  *Config
}

// Decide returns the rule that blocks (or, in log mode, flags) a request.
// Priority:
//  1. A denylist match always wins, on every route.
//  2. With a successful classification and a decisions policy, the route's
//     thresholds replace the standalone cutoffs.
//  3. Otherwise (no decisions, no classifier, or the detector failed): the
//     standalone heuristic cutoff, then the standalone ML cutoff when a
//     score is available.
func Decide(in Input) (string, bool) {
	if id, ok := MatchDenylist(in.Denylist, in.Inputs); ok {
		return id, true
	}

	mlOK := in.ML != nil && in.ML.OK

	if in.Decisions != nil && mlOK {
		return in.Decisions.ForPath(in.Path).Decide(in.Heuristic.TotalOrZero(), in.ML.Score)
	}

	if in.Heuristic.ReachesThreshold() {
		return "heuristic_score", true
	}
	// Reached with a valid ML score only when there is no decisions policy.
	if mlOK && in.Classifier != nil && in.ML.Score >= in.Classifier.Threshold {
		return "ml_score", true
	}
	return "", false
}
