package event

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// eventSchema compiles the vendored raci-event-1 schema (testdata/schemas).
func eventSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, f := range []struct{ file, id string }{
		{"raci-1.schema.json", "https://raci.sh/schemas/raci-1.schema.json"},
		{"raci-event-1.schema.json", "https://raci.sh/schemas/raci-event-1.schema.json"},
	} {
		data, err := os.ReadFile(filepath.Join("testdata", "schemas", f.file))
		if err != nil {
			t.Fatal(err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := c.AddResource(f.id, doc); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile("https://raci.sh/schemas/raci-event-1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validates(t *testing.T, s *jsonschema.Schema, line []byte) error {
	t.Helper()
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(line))
	if err != nil {
		return err
	}
	return s.Validate(doc)
}

// TestSamplesMatchTheSchema checks every event this package writes against
// the spec's own schema.
func TestSamplesMatchTheSchema(t *testing.T) {
	s := eventSchema(t)
	for label, e := range samples(t) {
		if err := validates(t, s, mustLine(t, e)); err != nil {
			t.Errorf("%s: %v", label, err)
		}
	}
}

// TestRejectionsMatchTheSchema checks that the rejection table agrees with
// the schema, so Parse rejects what the schema rejects.
func TestRejectionsMatchTheSchema(t *testing.T) {
	s := eventSchema(t)
	samples := samples(t)
	for _, r := range rejections() {
		if !r.bySchema {
			continue
		}
		line := mutate(t, mustLine(t, samples[r.sample]), r.f)
		if err := validates(t, s, line); err == nil {
			t.Errorf("%s: the schema accepts it", r.label)
		}
	}
}
