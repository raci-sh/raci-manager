// Package schematest compiles the spec's JSON schemas, vendored in schemas/,
// for tests that check the manager's output against them. Only tests import
// it.
package schematest

import (
	"bytes"
	"embed"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas/*.schema.json
var files embed.FS

// The schemas, by file name without extension.
const (
	Raci1   = "raci-1"
	Event1  = "raci-event-1"
	View1   = "raci-view-1"
	Report1 = "raci-report-1"
)

var names = []string{Raci1, Event1, View1, Report1}

// Compile returns the named schema, with the others loaded for its references.
func Compile(name string) (*jsonschema.Schema, error) {
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	for _, n := range names {
		data, err := files.ReadFile("schemas/" + n + ".schema.json")
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", n, err)
		}
		if err := c.AddResource(url(n), doc); err != nil {
			return nil, err
		}
	}
	return c.Compile(url(name))
}

// Validate checks the JSON document data against s.
func Validate(s *jsonschema.Schema, data []byte) error {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	return s.Validate(doc)
}

func url(name string) string { return "https://raci.sh/schemas/" + name + ".schema.json" }
