package inspect

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"tollgate/internal/scenario"
	"tollgate/internal/waferr"
)

func TestInputsNormalized(t *testing.T) {
	opts := Options{Normalize: true, Headers: []string{"x-search"}}
	tests := []struct {
		name   string
		target string
		header string // X-Search value, if any
		want   []string
	}{
		{"plus becomes space in query", "/search?q=tea+cup", "", []string{"/search", "tea cup"}},
		{"decoded once only", "/s?q=%253Cscript%253E", "", []string{"/s", "%3cscript%3e"}},
		{"bare parameter is inspected whole", "/s?union+select", "", []string{"/s", "union select"}},
		{"names are not inspected", "/s?%3Cscript=x", "", []string{"/s", "x"}},
		{"empty value", "/s?flag=", "", []string{"/s", ""}},
		{"repetitions kept apart", "/s?a=union&a=select", "", []string{"/s", "union", "select"}},
		{"plus stays plus in path", "/a+b", "", []string{"/a+b"}},
		{"full-width header is folded", "/s", "＜ＳＣＲＩＰＴ", []string{"/s", "<script"}},
		{"case folding of ß", "/s?q=Stra%C3%9Fe", "", []string{"/s", "strasse"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tt.target, nil)
			if tt.header != "" {
				r.Header.Set("X-Search", tt.header)
			}
			got, err := Inputs(r, nil, opts)
			if err != nil {
				t.Fatal(err)
			}
			// Without body parsing the raw (empty) body is the last input.
			if want := append(tt.want, ""); !slices.Equal(got, want) {
				t.Errorf("got %q, want %q", got, want)
			}
		})
	}
}

func TestInputsRawWithoutNormalization(t *testing.T) {
	r := httptest.NewRequest(http.MethodGet, "/s?q=%3Cscript", nil)
	r.Header.Set("X-Search", "<script")
	got, err := Inputs(r, []byte("body"), Options{Headers: []string{"X-Search"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"/s?q=%3Cscript", "body"}; !slices.Equal(got, want) {
		t.Errorf("got %q, want %q (headers must be ignored without normalization)", got, want)
	}
}

func TestInputsRejectsBadEncoding(t *testing.T) {
	for _, target := range []string{"/s?q=%ZZ", "/s?q=%FF", "/s?%ZZ=1", "/s%FF"} {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		if _, err := Inputs(r, nil, Options{Normalize: true}); !errors.Is(err, waferr.InvalidRequest) {
			t.Errorf("%s: err = %v, want invalid_request", target, err)
		}
	}
}

func TestBodyInputs(t *testing.T) {
	tests := []struct {
		name    string
		ctype   string
		body    string
		want    []string
		wantErr *waferr.Error
	}{
		{"json string values", "application/json", `{"c":"` + scenario.JSONEscape("<") + `script","n":[{"name":"Mira"}]}`, []string{"<script", "Mira"}, nil},
		{"media type is case-insensitive", "Application/JSON; charset=utf-8", `{"c":"x"}`, []string{"x"}, nil},
		{"form values", "application/x-www-form-urlencoded", "a=x+y&a=%C3%A9&bare", []string{"x y", "é", ""}, nil},
		{"text is not decoded", "text/plain", "a+b%41", []string{"a+b%41"}, nil},
		{"empty body adds nothing", "", "", nil, nil},
		{"duplicate key", "application/json", `{"a":1,"a":2}`, nil, waferr.InvalidRequest},
		{"invalid utf-8", "text/plain", "\xff", nil, waferr.InvalidRequest},
		{"bad form escape", "application/x-www-form-urlencoded", "a=%ZZ", nil, waferr.InvalidRequest},
		{"unsupported type", "application/xml", "<a/>", nil, waferr.Unsupported},
		{"missing type", "", "x", nil, waferr.Unsupported},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := http.Header{}
			if tt.ctype != "" {
				h.Set("Content-Type", tt.ctype)
			}
			got, err := BodyInputs(h, []byte(tt.body))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(got, tt.want) {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestBodyInputsRejectsEncoding(t *testing.T) {
	h := http.Header{"Content-Type": {"text/plain"}, "Content-Encoding": {"gzip"}}
	if _, err := BodyInputs(h, []byte("x")); !errors.Is(err, waferr.Unsupported) {
		t.Errorf("gzip: err = %v, want unsupported_body", err)
	}
	h.Set("Content-Encoding", "identity")
	if _, err := BodyInputs(h, []byte("x")); err != nil {
		t.Errorf("identity: unexpected err %v", err)
	}
}

func TestReadBodyLimitCountsBytes(t *testing.T) {
	read := func(body string) error {
		r := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(body))
		_, err := ReadBody(r, 4)
		return err
	}
	if err := read("éé"); err != nil { // exactly 4 bytes
		t.Errorf("4 bytes: unexpected err %v", err)
	}
	if err := read("ééa"); !errors.Is(err, waferr.BodyTooLarge) { // 5 bytes
		t.Errorf("5 bytes: err = %v, want body_too_large", err)
	}
}
