package response

import (
	"errors"
	"strings"
	"testing"
	"testing/iotest"

	"tollgate/internal/scenario"
	"tollgate/internal/waferr"
)

var esc = scenario.JSONEscape

func testPolicy(t *testing.T, maxBytes int64) *Policy {
	t.Helper()
	p := &Policy{MaxBytes: maxBytes, DenyPatterns: []string{"INTERNAL_KEY_[A-Z0-9]+"}}
	if err := p.Compile(); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRead(t *testing.T) {
	p := testPolicy(t, 64)
	tests := []struct {
		name    string
		body    string
		wantErr *waferr.Error
	}{
		{"clean", `{"results":[]}`, nil},
		{"raw leak", `{"debug":"INTERNAL_KEY_7F2A"}`, waferr.ResponseLeak},
		{"escaped value", `{"debug":"` + esc("I") + `NTERNAL_KEY_7F2A"}`, waferr.ResponseLeak},
		{"escaped key", `{"` + esc("I") + `NTERNAL_KEY_7F2A":1}`, waferr.ResponseLeak},
		{"duplicate key hides leak", `{"d":"` + esc("I") + `NTERNAL_KEY_7F2A","d":"clean"}`, waferr.ResponseLeak},
		{"NaN body: raw check only", `{"v":NaN,"s":"INTERNAL_KEY_9"}`, waferr.ResponseLeak},
		// Known limitation: invalid JSON gets only the raw-text check, so an
		// escaped key inside a NaN body is not decoded.
		{"NaN body with escaped leak", `{"v":NaN,"s":"` + esc("I") + `NTERNAL_KEY_9"}`, nil},
		{"NaN body clean", `{"v":NaN,"s":"ok"}`, nil},
		{"invalid utf-8 around leak", "\xff\xfeINTERNAL_KEY_Z\xff", waferr.ResponseLeak},
		{"partial marker", `{"m":"INTERNAL_"}`, nil},
		{"strings are not joined", `{"a":"INTERNAL_","b":"KEY_1"}`, nil},
		{"exactly at limit", strings.Repeat("x", 64), nil},
		{"over limit", strings.Repeat("x", 65), waferr.ResponseTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := p.Read(strings.NewReader(tt.body))
			if tt.wantErr != nil {
				if !errors.Is(err, tt.wantErr) {
					t.Fatalf("err = %v, want %v", err, tt.wantErr)
				}
				return
			}
			if err != nil || string(got) != tt.body {
				t.Fatalf("got %q, %v; want the body unchanged", got, err)
			}
		})
	}
}

func TestReadTruncated(t *testing.T) {
	truncated := iotest.ErrReader(errors.New("unexpected EOF"))
	if _, err := testPolicy(t, 64).Read(truncated); !errors.Is(err, waferr.OriginUnavailable) {
		t.Errorf("err = %v, want origin_unavailable", err)
	}

	var none *Policy // no response section
	if _, err := none.Read(iotest.ErrReader(errors.New("boom"))); !errors.Is(err, waferr.OriginUnavailable) {
		t.Errorf("nil policy: err = %v, want origin_unavailable", err)
	}
}
