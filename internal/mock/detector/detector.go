// Package detector is a stand-in for the ML attack detector. It speaks the
// same protocol the firewall expects:
//
//	POST /classify  {"inputs": ["...", ...]}  ->  {"score": 0..100}
//
// By default it scores with a tiny keyword "model" (Score). It is a toy for
// demos and tests, not a real classifier. Behaviour can be switched to a
// fixed score or to failure modes to exercise the firewall's fail-open
// fallback.
package detector

import (
	"encoding/json"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Behaviour controls how the mock answers. The zero value uses the toy model.
type Behaviour struct {
	FixedScore *int          // always answer this score
	Fail       bool          // answer HTTP 503 (detector unavailable)
	Delay      time.Duration // wait before answering (> 200 ms triggers the firewall's timeout)
}

// Server is the mock detector. It records the inputs of the last call so
// tests can check exactly what the firewall sent.
type Server struct {
	mu         sync.Mutex
	behaviour  Behaviour
	lastInputs []string
	calls      atomic.Int64
}

// New returns a mock detector with the given behaviour.
func New(b Behaviour) *Server { return &Server{behaviour: b} }

// SetBehaviour changes how the mock answers from now on.
func (s *Server) SetBehaviour(b Behaviour) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.behaviour = b
}

// Calls returns how many classify requests were received.
func (s *Server) Calls() int64 { return s.calls.Load() }

// LastInputs returns the inputs of the most recent classify request.
func (s *Server) LastInputs() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.lastInputs...)
}

// ServeHTTP handles POST /classify.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/classify" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	s.calls.Add(1)

	var req struct {
		Inputs []string `json:"inputs"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}

	s.mu.Lock()
	s.lastInputs = req.Inputs
	b := s.behaviour
	s.mu.Unlock()

	if b.Delay > 0 {
		select {
		case <-time.After(b.Delay):
		case <-r.Context().Done():
			return
		}
	}
	if b.Fail {
		http.Error(w, "detector unavailable", http.StatusServiceUnavailable)
		return
	}

	score := Score(req.Inputs)
	if b.FixedScore != nil {
		score = *b.FixedScore
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]int{"score": score})
}

// keywordWeights is the toy model: suspicious fragments and how much each
// adds to the score.
var keywordWeights = []struct {
	fragment string
	weight   int
}{
	{"sleep(", 60},
	{"<script", 60},
	{"union select", 50},
	{"or 1=1", 35},
	{"'", 10},
	{"#", 7},
	{"--", 25},
	{"password_hash", 20},
}

// Score is the toy model: it sums the weights of the suspicious fragments
// found in any input (each counted once), capped at 100. Inputs arrive
// already normalized (lowercase) when the firewall has normalization on.
func Score(inputs []string) int {
	joined := strings.ToLower(strings.Join(inputs, "\n"))
	score := 0
	for _, kw := range keywordWeights {
		if strings.Contains(joined, kw.fragment) {
			score += kw.weight
		}
	}
	return min(score, 100)
}
