package schematest

import "testing"

func TestEverySchemaCompiles(t *testing.T) {
	for _, n := range names {
		if _, err := Compile(n); err != nil {
			t.Errorf("%s: %v", n, err)
		}
	}
}

func TestValidate(t *testing.T) {
	s, err := Compile(Report1)
	if err != nil {
		t.Fatal(err)
	}
	zero := "blake3:" + "0000000000000000000000000000000000000000000000000000000000000000"
	if err := Validate(s, []byte(`{"findings":[],"log_head":{"hash":"`+zero+`","seq":0},"realm":"sh.raci"}`)); err != nil {
		t.Errorf("valid report: %v", err)
	}
	if err := Validate(s, []byte(`{"findings":[]}`)); err == nil {
		t.Error("incomplete report validated")
	}
	if err := Validate(s, []byte(`{`)); err == nil {
		t.Error("broken JSON validated")
	}
	if _, err := Compile("nope"); err == nil {
		t.Error("unknown schema compiled")
	}
}
