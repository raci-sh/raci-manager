package view

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/internal/schematest"
	"github.com/raci-sh/raci-manager/src/model"
)

func checkSchema(t *testing.T, data []byte) {
	t.Helper()
	s, err := schematest.Compile(schematest.View1)
	if err != nil {
		t.Fatal(err)
	}
	if err := schematest.Validate(s, data); err != nil {
		t.Errorf("not a raci-view-1 file: %v\n%s", err, data)
	}
}

func TestEmptyViewBytes(t *testing.T) {
	v := Empty("sh.raci")
	b, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	want := `{"constraints":{"enabled":[],"pairs":[]},"entries":[],"log":{"head_hash":"blake3:` +
		strings.Repeat("0", 64) + `","head_seq":0},"pins":{},"raci":"1","realm":"sh.raci","resources":[],"rules_in_force":[]}`
	if string(b) != want {
		t.Errorf("got  %s\nwant %s", b, want)
	}
	checkSchema(t, b)
}

func TestMarshalWritesNilMembersEmpty(t *testing.T) {
	v := View{Raci: FormatVersion, Realm: "sh.raci", Log: LogHead{HeadHash: digest.Zero}}
	b, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	e := Empty("sh.raci")
	want, _ := e.Marshal()
	if string(b) != string(want) {
		t.Errorf("got  %s\nwant %s", b, want)
	}
}

func TestNormalizeOrdersArrays(t *testing.T) {
	v := Empty("sh.raci")
	ex := func(id model.ResourceID) model.ResourceRef { return model.ResourceRef{Realm: "sh.raci", ID: id} }
	v.Entries = []model.Entry{
		{Activity: "update", Party: "bob", Resource: ex("billing"), Roles: "R"},
		{Activity: "add", Party: "zed", Resource: ex("billing"), Roles: "I"},
		{Activity: "add", Party: "amy", Resource: ex("billing"), Roles: "A"},
		{Activity: "add", Party: "amy", Resource: ex("audit"), Roles: "C"},
		{Activity: "add", Party: "amy", Resource: model.ResourceRef{Realm: "sh", ID: "zz"}, Roles: "C"},
	}
	v.Resources = []model.Resource{{ID: "billing", Type: "module"}, {ID: "audit", Type: "audit", Parent: &model.ResourceRef{Realm: "sh.raci", ID: "billing"}}}
	v.RulesInForce = []RuleInForce{{RuleID: "RACIINF-002"}, {RuleID: "RACIINF-001"}}
	v.Constraints.Enabled = []constraint.Name{constraint.SingleResponsible, constraint.MinRA, constraint.MinRA}
	v.Constraints.Pairs = []json.RawMessage{
		json.RawMessage(`{"relation":"any","b":{"roles":"A"},"a":{"roles":"R"}}`),
		json.RawMessage(`{"a":{"roles":"A"},"b":{"roles":"R"},"relation":"any"}`),
		json.RawMessage(`{"a":{"roles":"C"},"b":{"roles":"R"},"relation":"any"}`),
	}
	if err := v.Normalize(); err != nil {
		t.Fatal(err)
	}
	var got []string
	for _, e := range v.Entries {
		got = append(got, string(e.Resource.Realm)+":"+string(e.Resource.ID)+"/"+string(e.Activity)+"/"+string(e.Party))
	}
	if strings.Join(got, ",") != "sh:zz/add/amy,sh.raci:audit/add/amy,sh.raci:billing/add/amy,sh.raci:billing/add/zed,sh.raci:billing/update/bob" {
		t.Errorf("entries: %v", got)
	}
	if v.Resources[0].ID != "audit" || v.RulesInForce[0].RuleID != "RACIINF-001" ||
		strings.Join([]string{string(v.Constraints.Enabled[0]), string(v.Constraints.Enabled[1])}, ",") != "min-ra,single-responsible" ||
		len(v.Constraints.Enabled) != 2 {
		t.Errorf("not normalized: %+v", v)
	}
	pairs := []string{}
	for _, p := range v.Constraints.Pairs {
		pairs = append(pairs, string(p))
	}
	want := []string{
		`{"a":{"roles":"A"},"b":{"roles":"R"},"relation":"any"}`,
		`{"a":{"roles":"C"},"b":{"roles":"R"},"relation":"any"}`,
	}
	if strings.Join(pairs, "\n") != strings.Join(want, "\n") {
		t.Errorf("pairs:\n%s", strings.Join(pairs, "\n"))
	}
}

func TestNormalizePairRejects(t *testing.T) {
	for _, raw := range []string{`[`, `{"a":{},"b":{}}`, `{"a":{},"relation":"any"}`, `{"a":[,"b":{},"relation":"any"}`} {
		if _, err := NormalizePair(json.RawMessage(raw)); err == nil {
			t.Errorf("%s: accepted", raw)
		}
	}
	v := Empty("sh.raci")
	v.Constraints.Pairs = []json.RawMessage{json.RawMessage(`{}`)}
	if _, err := v.Marshal(); err == nil {
		t.Error("a view with a broken pair marshalled")
	}
}

func TestReadHead(t *testing.T) {
	e := Empty("sh.raci")
	b, _ := e.Marshal()
	if h, err := ReadHead(b); err != nil || h.HeadSeq != 0 || h.HeadHash != digest.Zero {
		t.Errorf("empty view: %+v %v", h, err)
	}
	good := `{"log":{"head_hash":"` + string(digestA) + `","head_seq":3}}`
	if h, err := ReadHead([]byte(good)); err != nil || h.HeadSeq != 3 || h.HeadHash != digestA {
		t.Errorf("head: %+v %v", h, err)
	}
	for _, bad := range []string{
		``, `{`, `{}`, `{"log":null}`, `{"log":{"head_hash":"x","head_seq":3}}`,
		`{"log":{"head_hash":"` + string(digest.Zero) + `","head_seq":3}}`,
		`{"log":{"head_hash":"` + string(digestA) + `","head_seq":0}}`,
		`{"log":{"head_hash":"` + string(digestA) + `","head_seq":-1}}`,
	} {
		if _, err := ReadHead([]byte(bad)); err == nil {
			t.Errorf("%q: read", bad)
		}
	}
}

func TestHeadPosition(t *testing.T) {
	heads := []event.Head{{Seq: 1, Hash: digestA}, {Seq: 2, Hash: digestB}}
	for _, c := range []struct {
		h     LogHead
		heads []event.Head
		want  Position
	}{
		{LogHead{HeadHash: digest.Zero}, nil, Current},
		{LogHead{HeadHash: digest.Zero}, heads, Stale},
		{LogHead{HeadSeq: 2, HeadHash: digestB}, heads, Current},
		{LogHead{HeadSeq: 1, HeadHash: digestA}, heads, Stale},
		{LogHead{HeadSeq: 1, HeadHash: digestB}, heads, Ahead},
		{LogHead{HeadSeq: 3, HeadHash: digestB}, heads, Ahead},
		{LogHead{HeadSeq: 1, HeadHash: digestA}, nil, Ahead},
	} {
		if got := c.h.In(c.heads); got != c.want {
			t.Errorf("%+v in %d heads: got %d, want %d", c.h, len(c.heads), got, c.want)
		}
	}
}

func TestBuild(t *testing.T) {
	b := newLog(t)
	b.change(newRes("billing", "module", nil))
	v, err := Build(realm, b.read(), nil)
	if err != nil || len(v.Resources) != 1 {
		t.Errorf("build: %+v %v", v, err)
	}

	torn := append(b.data(), []byte(`{"raci":"1"`)...)
	if _, err := Build(realm, eventlog.Check(torn), nil); !errors.Is(err, ErrNotReplayable) {
		t.Errorf("torn log: %v", err)
	}

	b.unfinished(newRes("audit", "audit", nil))
	if _, err := Build(realm, b.read(), nil); !errors.Is(err, ErrNotReplayable) {
		t.Errorf("unfinished change: %v", err)
	}
}

func TestRebuild(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	b := newLog(t)
	b.change(newRes("billing", "module", nil))
	early := b.read()

	if err := Rebuild(path, realm, early, nil); err != nil {
		t.Fatal(err)
	}
	b.change(entry(event.EntryAdd, own("billing"), "deliver", "github:bob", "", "AR"))
	res := b.read()
	if err := Rebuild(path, realm, res, nil); err != nil {
		t.Fatalf("stale view: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	want, _ := Build(realm, res, nil)
	wantBytes, _ := want.Marshal()
	if string(data) != string(wantBytes) {
		t.Errorf("file:\n%s\nwant:\n%s", data, wantBytes)
	}
	checkSchema(t, data)
	if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
		t.Errorf("mode: %v %v", fi.Mode(), err)
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}

	// The view is now ahead of the shorter log: never rebuilt over.
	if err := Rebuild(path, realm, early, nil); !errors.Is(err, ErrViewAhead) {
		t.Errorf("view ahead: %v", err)
	}
	if err := os.WriteFile(path, []byte("garbage"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Rebuild(path, realm, res, nil); !errors.Is(err, ErrViewAhead) {
		t.Errorf("unreadable view: %v", err)
	}
	if got, _ := os.ReadFile(path); string(got) != "garbage" {
		t.Error("the evidence was overwritten")
	}

	if err := Rebuild(dir, realm, res, nil); err == nil || errors.Is(err, ErrViewAhead) {
		t.Errorf("a directory as the view: %v", err)
	}
	b.unfinished(newRes("audit", "audit", nil))
	if err := Rebuild(filepath.Join(t.TempDir(), FileName), realm, b.read(), nil); !errors.Is(err, ErrNotReplayable) {
		t.Errorf("unreplayable log: %v", err)
	}
}

func TestWriteFileErrors(t *testing.T) {
	v := Empty(realm)
	if err := WriteFile(filepath.Join(t.TempDir(), "missing", FileName), &v); err == nil {
		t.Error("wrote into a missing directory")
	}
	v.Constraints.Pairs = []json.RawMessage{json.RawMessage(`{}`)}
	if err := WriteFile(filepath.Join(t.TempDir(), FileName), &v); err == nil {
		t.Error("wrote a view that does not marshal")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, FileName)
	if err := os.Mkdir(target, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(target, "x"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	v = Empty(realm)
	if err := WriteFile(target, &v); err == nil {
		t.Error("renamed over a non-empty directory")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 1 {
		t.Errorf("temporary file left: %v", entries)
	}
}
