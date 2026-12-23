// Package jsonx extracts strings from JSON documents for inspection. It uses
// json.Decoder.Token instead of unmarshalling into maps, because a map keeps
// only the last value of a duplicated key and would hide the others.
package jsonx

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
)

// ErrInvalid means the body is not exactly one valid JSON value, or it has a
// duplicate key.
var ErrInvalid = errors.New("invalid JSON")

// StrictValues returns every string value in the document, at any depth, in
// document order. Keys, numbers, booleans and null contribute nothing.
//
// It is strict: malformed JSON, trailing data, non-JSON constants (NaN,
// Infinity) and duplicate decoded keys within any object all return
// ErrInvalid. Use it when the firewall must see exactly what the application
// will see.
func StrictValues(body []byte) ([]string, error) {
	// json.Valid checks the whole input: exactly one value, optional
	// surrounding whitespace, no NaN/Infinity.
	if !json.Valid(body) {
		return nil, ErrInvalid
	}

	dec := newDecoder(body)
	var values []string
	if err := walkStrict(dec, &values); err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrInvalid
	}
	return values, nil
}

func walkStrict(dec *json.Decoder, values *[]string) error {
	tok, err := dec.Token()
	if err != nil {
		return ErrInvalid
	}

	switch t := tok.(type) {
	case string:
		*values = append(*values, t)
	case json.Delim:
		switch t {
		case '{':
			// Keys are compared after decoding, so "name" and "\u006eame"
			// are duplicates. Each object tracks its own keys.
			seen := make(map[string]bool)
			for dec.More() {
				keyTok, err := dec.Token()
				if err != nil {
					return ErrInvalid
				}
				key, ok := keyTok.(string)
				if !ok || seen[key] {
					return ErrInvalid
				}
				seen[key] = true
				if err := walkStrict(dec, values); err != nil {
					return err
				}
			}
		case '[':
			for dec.More() {
				if err := walkStrict(dec, values); err != nil {
					return err
				}
			}
		default:
			return ErrInvalid
		}
		if _, err := dec.Token(); err != nil { // closing '}' or ']'
			return ErrInvalid
		}
	}
	// json.Number, bool and nil contribute nothing.
	return nil
}

// AllStrings returns every decoded string in a valid JSON document: object
// keys and values at any depth, including every value of a duplicated key.
// ok is false when the body is not valid JSON (for example, it contains NaN).
// Use it to search for secrets that JSON escapes could hide.
func AllStrings(body []byte) (strs []string, ok bool) {
	if !json.Valid(body) {
		return nil, false
	}
	dec := newDecoder(body)
	for {
		tok, err := dec.Token()
		if err != nil { // io.EOF once the (already validated) document ends
			return strs, true
		}
		if s, isStr := tok.(string); isStr {
			strs = append(strs, s)
		}
	}
}

func newDecoder(body []byte) *json.Decoder {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber() // numbers are skipped; don't fail on huge values
	return dec
}
