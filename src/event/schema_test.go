package event

import (
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/raci-sh/raci-manager/src/internal/schematest"
)

// eventSchema compiles the vendored raci-event-1 schema.
func eventSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	s, err := schematest.Compile(schematest.Event1)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestSamplesMatchTheSchema checks every event this package writes against
// the spec's own schema.
func TestSamplesMatchTheSchema(t *testing.T) {
	s := eventSchema(t)
	for label, e := range samples(t) {
		if err := schematest.Validate(s, mustLine(t, e)); err != nil {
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
		if err := schematest.Validate(s, line); err == nil {
			t.Errorf("%s: the schema accepts it", r.label)
		}
	}
}
