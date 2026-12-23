package jsonx

import (
	"slices"
	"testing"

	"tollgate/internal/scenario"
)

var esc = scenario.JSONEscape

func TestStrictValues(t *testing.T) {
	tests := []struct {
		name    string
		body    string
		want    []string
		wantErr bool
	}{
		{"string values at any depth", `{"a":"x","b":[1,true,null,{"c":"y"}]}`, []string{"x", "y"}, false},
		{"keys and non-strings are skipped", `{"k":1,"n":null}`, nil, false},
		{"escapes are decoded", `{"c":"` + esc("<") + `script"}`, []string{"<script"}, false},
		{"huge numbers are fine", `{"n":2.5e400,"s":"ok"}`, []string{"ok"}, false},
		{"trailing whitespace is fine", "{\"a\":\"x\"}\n  ", []string{"x"}, false},
		{"same key in different objects", `{"a":{"x":"1"},"b":{"x":"2"}}`, []string{"1", "2"}, false},
		{"duplicate key", `{"a":"1","a":"2"}`, nil, true},
		{"duplicate after decoding", `{"name":"1","` + esc("n") + `ame":"2"}`, nil, true},
		{"nested duplicate", `{"a":{"x":1,"x":2}}`, nil, true},
		{"trailing data", `{"a":"1"} {}`, nil, true},
		{"NaN", `{"a":NaN}`, nil, true},
		{"malformed", `{"a":`, nil, true},
		{"empty", ``, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := StrictValues([]byte(tt.body))
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tt.wantErr)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestAllStrings(t *testing.T) {
	got, ok := AllStrings([]byte(`{"k":"v","k":"` + esc("I") + `NTERNAL","n":[{"deep":"x"}]}`))
	want := []string{"k", "v", "k", "INTERNAL", "n", "deep", "x"}
	if !ok || !slices.Equal(got, want) {
		t.Errorf("got %q (ok=%v), want %q", got, ok, want)
	}

	if _, ok := AllStrings([]byte(`{"v":NaN}`)); ok {
		t.Error("NaN body should not count as valid JSON")
	}
}
