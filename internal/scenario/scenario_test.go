package scenario

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestJSONEscape(t *testing.T) {
	escaped := JSONEscape("<script>")
	backslashU := string('\\') + "u"
	if strings.Contains(escaped, "<") || !strings.HasPrefix(escaped, backslashU) || len(escaped) != 6*len("<script>") {
		t.Fatalf("JSONEscape(<script>) = %q, want six-character escapes only", escaped)
	}
	var decoded string
	if err := json.Unmarshal([]byte(`"`+escaped+`"`), &decoded); err != nil || decoded != "<script>" {
		t.Errorf("decodes to %q (%v), want <script>", decoded, err)
	}
}

func TestScenariosAreWellFormed(t *testing.T) {
	seen := map[string]bool{}
	for _, s := range All() {
		if seen[s.Name] {
			t.Errorf("duplicate scenario name %q", s.Name)
		}
		seen[s.Name] = true
		if _, err := s.NewRequest("http://127.0.0.1:8080"); err != nil {
			t.Errorf("%s: %v", s.Name, err)
		}
		// The escaped-XSS scenario must not contain the raw attack text,
		// otherwise it would not test JSON decoding at all.
		if strings.Contains(s.Name, "JSON escapes") && strings.Contains(s.Body, "<script") {
			t.Errorf("%s: body contains a literal <script", s.Name)
		}
	}
}
