// Package policy loads the firewall's JSON policy file. Every feature
// beyond plain proxying is switched on by a section of this file; a missing
// section keeps the earlier behaviour.
package policy

import (
	"encoding/json"
	"fmt"
	"os"

	"tollgate/internal/decision"
	"tollgate/internal/detector"
	"tollgate/internal/heuristics"
	"tollgate/internal/inspect"
	"tollgate/internal/patch"
	"tollgate/internal/response"
)

// Modes: block rejects matching requests; log forwards them and reports the
// match in X-WAF-Match.
const (
	ModeBlock = "block"
	ModeLog   = "log"
)

// Policy mirrors the policy file. Pointer sections are nil when absent.
type Policy struct {
	Mode           string               `json:"mode"`
	Denylist       []decision.Rule      `json:"denylist"`
	Normalization  bool                 `json:"normalization"`
	InspectHeaders []string             `json:"inspect_headers"`
	Heuristics     *heuristics.Config   `json:"heuristics"`
	Classifier     *detector.Classifier `json:"classifier"`
	Decisions      *decision.Config     `json:"decisions"`
	Inspection     *Inspection          `json:"inspection"`
	Response       *response.Policy     `json:"response"`
	VirtualPatches []patch.Patch        `json:"virtual_patches"`
}

// Inspection is the "inspection" section: body parsing and a byte limit.
type Inspection struct {
	MaxBodyBytes int64 `json:"max_body_bytes"` // 0 means no limit
}

// Load reads and validates the policy file. An empty path gives the default
// policy: block mode with no rules.
func Load(path string) (*Policy, error) {
	p := &Policy{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(data, p); err != nil {
			return nil, err
		}
	}

	switch p.Mode {
	case "":
		p.Mode = ModeBlock
	case ModeBlock, ModeLog:
	default:
		return nil, fmt.Errorf("unknown mode %q", p.Mode)
	}

	if p.Heuristics != nil {
		if err := p.Heuristics.Compile(); err != nil {
			return nil, err
		}
	}
	if p.Response != nil {
		if err := p.Response.Compile(); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Blocking reports whether matches are rejected (block mode) rather than
// only reported (log mode).
func (p *Policy) Blocking() bool { return p.Mode == ModeBlock }

// InspectOptions returns how requests are turned into inspection inputs.
func (p *Policy) InspectOptions() inspect.Options {
	return inspect.Options{
		Normalize: p.Normalization,
		Headers:   p.InspectHeaders,
		ParseBody: p.Inspection != nil,
	}
}

// MaxBodyBytes returns the request body limit, or 0 for no limit.
func (p *Policy) MaxBodyBytes() int64 {
	if p.Inspection == nil {
		return 0
	}
	return p.Inspection.MaxBodyBytes
}
