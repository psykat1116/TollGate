// Package patch implements virtual patches: firewall rules that restrict one
// known-flawed operation of the application until its code is fixed.
package patch

import (
	"bytes"
	"encoding/json"
	"net/http"
	"slices"

	"tollgate/internal/jsonx"
)

// Patch restricts one operation: on a matching method and path, the body's
// top-level Argument must be a nonempty array whose elements are all
// strings from AllowedValues.
type Patch struct {
	ID            string   `json:"id"`
	Method        string   `json:"method"`
	Path          string   `json:"path"`
	Argument      string   `json:"argument"`
	AllowedValues []string `json:"allowed_values"`
}

// Applies matches the method and the once-decoded path exactly and
// case-sensitively; the query string plays no part.
func (p *Patch) Applies(r *http.Request) bool {
	return r.Method == p.Method && r.URL.Path == p.Path
}

// Allows reports whether body satisfies the patch. Invalid requests are
// rejected, never repaired: the forwarded body is always the original.
func (p *Patch) Allows(body []byte) bool {
	// Strict validation independent of Content-Type and of body inspection:
	// exactly one valid JSON value, no duplicate keys at any depth.
	if _, err := jsonx.StrictValues(body); err != nil {
		return false
	}

	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return false
	}
	obj, ok := doc.(map[string]any)
	if !ok {
		return false
	}
	arr, ok := obj[p.Argument].([]any)
	if !ok || len(arr) == 0 {
		return false
	}
	for _, el := range arr {
		s, ok := el.(string)
		if !ok || !slices.Contains(p.AllowedValues, s) {
			return false
		}
	}
	return true
}

// FirstFailing returns the ID of the first patch that applies to the request
// and is not satisfied. Every matching patch must pass.
func FirstFailing(patches []Patch, r *http.Request, body []byte) (string, bool) {
	for i := range patches {
		p := &patches[i]
		if p.Applies(r) && !p.Allows(body) {
			return p.ID, true
		}
	}
	return "", false
}
