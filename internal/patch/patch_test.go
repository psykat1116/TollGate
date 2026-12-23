package patch

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

var exportPatch = Patch{
	ID: "export-fields", Method: "POST", Path: "/api/export",
	Argument: "fields", AllowedValues: []string{"customer_id", "name"},
}

func TestAllows(t *testing.T) {
	tests := map[string]bool{
		`{"fields":["customer_id","name"]}`:           true,
		`{"fields":["name"],"x":{"password_hash":1}}`: true, // other keys don't matter
		`{"fields":["name","password_hash"]}`:         false,
		`{"fields":[]}`:                               false,
		`{"fields":"name"}`:                           false,
		`{"fields":["Name"]}`:                         false,
		`{"fields":["name",1]}`:                       false,
		`{"fields":null}`:                             false,
		`{"other":["name"]}`:                          false,
		`{"fields":["name"],"fields":["name"]}`:       false, // duplicate key
		`{"fields":["name"],"x":{"a":1,"a":2}}`:       false, // nested duplicate
		`[{"fields":["name"]}]`:                       false,
		`{"fields":`:                                  false,
		``:                                            false,
	}
	for body, want := range tests {
		if got := exportPatch.Allows([]byte(body)); got != want {
			t.Errorf("%s: got %v, want %v", body, got, want)
		}
	}
}

func TestApplies(t *testing.T) {
	tests := []struct {
		method, target string
		want           bool
	}{
		{http.MethodPost, "/api/export", true},
		{http.MethodPost, "/api/%65xport", true}, // decoded once
		{http.MethodPost, "/api/export?x=1", true},
		{http.MethodPost, "/api/export/extra", false},
		{http.MethodPost, "/API/export", false},
		{http.MethodGet, "/api/export", false},
	}
	for _, tt := range tests {
		r := httptest.NewRequest(tt.method, tt.target, nil)
		if got := exportPatch.Applies(r); got != tt.want {
			t.Errorf("%s %s: got %v, want %v", tt.method, tt.target, got, tt.want)
		}
	}
}

func TestFirstFailing(t *testing.T) {
	second := Patch{ID: "second", Method: "POST", Path: "/api/export", Argument: "fields", AllowedValues: []string{"name"}}
	r := httptest.NewRequest(http.MethodPost, "/api/export", nil)

	id, failed := FirstFailing([]Patch{exportPatch, second}, r, []byte(`{"fields":["customer_id"]}`))
	if !failed || id != "second" {
		t.Errorf("got %q %v, want the second patch to fail", id, failed)
	}
}
