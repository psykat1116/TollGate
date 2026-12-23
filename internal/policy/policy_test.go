package policy

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadExamples(t *testing.T) {
	files, err := filepath.Glob("../../examples/policies/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no example policies found: %v", err)
	}
	for _, f := range files {
		if _, err := Load(f); err != nil {
			t.Errorf("%s: %v", f, err)
		}
	}
}

func TestDefaults(t *testing.T) {
	p, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Blocking() || p.MaxBodyBytes() != 0 || p.InspectOptions().ParseBody {
		t.Errorf("unexpected defaults: %+v", p)
	}
}

func TestLoadRejects(t *testing.T) {
	bad := map[string]string{
		"unknown mode":     `{"mode":"panic"}`,
		"bad signal regex": `{"heuristics":{"threshold":1,"signals":[{"id":"x","pattern":"(","weight":1}]}}`,
		"bad deny pattern": `{"response":{"deny_patterns":["["]}}`,
		"not json":         `{`,
	}
	for name, content := range bad {
		path := filepath.Join(t.TempDir(), "policy.json")
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("%s: expected an error", name)
		}
	}
}
