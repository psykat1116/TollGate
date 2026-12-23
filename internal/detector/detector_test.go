package detector

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestParseScore(t *testing.T) {
	valid := map[string]int{`{"score": 92}`: 92, `{"score":0}`: 0, `{"score":100}`: 100, "{\"score\":5}\n": 5}
	for body, want := range valid {
		if got, err := ParseScore([]byte(body)); err != nil || got != want {
			t.Errorf("%s: got %d, %v; want %d", body, got, err, want)
		}
	}

	invalid := []string{
		`{"score": true}`, `{"score": 92.5}`, `{"score": 92.0}`, `{"score": 9.2e1}`, `{"score": "92"}`,
		`{"score": 101}`, `{"score": -1}`, `{"score": null}`, `{}`, `null`, `[{"score":90}]`,
		`{"score":90}{"score":90}`, `{"score":`,
	}
	for _, body := range invalid {
		if _, err := ParseScore([]byte(body)); err == nil {
			t.Errorf("%s: expected an error", body)
		}
	}
}

func TestClassify(t *testing.T) {
	var gotInputs []string
	var gotHeaders http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeaders = r.Header.Clone()
		var req struct{ Inputs []string }
		json.NewDecoder(r.Body).Decode(&req)
		gotInputs = req.Inputs
		w.Write([]byte(`{"score": 77}`))
	}))
	defer srv.Close()

	res := New(srv.URL).Classify(context.Background(), []string{"/search", "1' and sleep(5)#", ""})
	if !res.OK || res.Score != 77 {
		t.Fatalf("got %+v, want OK score 77", res)
	}
	if want := []string{"/search", "1' and sleep(5)#", ""}; !slices.Equal(gotInputs, want) {
		t.Errorf("inputs sent = %q, want %q", gotInputs, want)
	}
	if gotHeaders.Get("Content-Type") != "application/json" || gotHeaders.Get("Authorization") != "" {
		t.Errorf("unexpected detector request headers: %v", gotHeaders)
	}
}

func TestClassifyFailuresAreUnavailable(t *testing.T) {
	handlers := map[string]http.HandlerFunc{
		"503": func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) },
		"redirect": func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		},
		"invalid": func(w http.ResponseWriter, r *http.Request) { w.Write([]byte(`{"score": 92.5}`)) },
		"truncated": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "20")
			w.Write([]byte(`{"score": 9`))
		},
		"slow": func(w http.ResponseWriter, r *http.Request) {
			time.Sleep(400 * time.Millisecond)
			w.Write([]byte(`{"score": 99}`))
		},
		// Each byte arrives in time, but the whole reply does not: the
		// deadline is total, so trickling cannot keep the call alive.
		"trickle": func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Length", "13")
			for _, b := range []byte(`{"score": 99}`) {
				w.Write([]byte{b})
				w.(http.Flusher).Flush()
				time.Sleep(30 * time.Millisecond)
			}
		},
	}
	for name, h := range handlers {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(h)
			defer srv.Close()

			start := time.Now()
			res := New(srv.URL).Classify(context.Background(), []string{"x"})
			if res.OK {
				t.Errorf("got %+v, want unavailable", res)
			}
			if elapsed := time.Since(start); elapsed > Deadline+150*time.Millisecond {
				t.Errorf("took %v, deadline is %v", elapsed, Deadline)
			}
		})
	}
}

func TestClassifyWithoutURL(t *testing.T) {
	if res := New("").Classify(context.Background(), nil); res.OK {
		t.Error("no --detector URL should be unavailable")
	}
}
