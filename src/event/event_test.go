package event

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/model"
)

const (
	id1    = "01938a2e-7b2c-7def-8abc-0123456789a1"
	id2    = "01938a2e-7b2c-7def-9abc-0123456789a2"
	change = "01938a2e-7b2c-7def-aabc-0123456789c1"
	ts     = "2026-11-21T10:00:00.000Z"
)

var someHash = digest.Sum([]byte("previous"))

// envelope returns an applied event of type typ at seq 2, payload not set.
func envelope(typ Type) *Event {
	return &Event{
		Raci: FormatVersion, ID: id1, Seq: 2, TS: ts, Realm: "com.example", Type: typ, ChangeID: change,
		Actor: Actor{Party: "github:alice", Via: ViaUser}, Outcome: Outcome{Status: Applied},
	}
}

func activitySetBody() json.RawMessage {
	return json.RawMessage(`{"kind":"activity-set","name":"rule-activities","resource-type":"rule","activities":["author","publish"]}`)
}

// samples returns one valid, sealed event of every type, keyed by a label.
func samples(t *testing.T) map[string]*Event {
	t.Helper()
	ref := model.ResourceRef{Realm: "com.example", ID: "billing"}
	body := activitySetBody()
	bodyHash, err := BodyHash(body)
	if err != nil {
		t.Fatal(err)
	}
	type spec struct {
		typ     Type
		payload any
		edit    func(*Event)
	}
	specs := map[string]spec{
		"entry": {TypeEntry, EntryPayload{Op: EntryAdd, Target: Target{Activity: "deliver", Party: "github:bob", Resource: ref}, Before: "", After: "R"},
			func(e *Event) { e.Constraints = Constraints{"min-ra": Pass, "single-responsible": Pass} }},
		"entry-inferred": {TypeEntry, EntryPayload{Op: EntryReplace, Target: Target{Activity: "deliver", Party: "github:bob", Resource: ref}, Before: "A", After: "AR",
			Conflict: &Conflict{Kept: "sh.raci:RACIDINF-001", Dropped: "RACIINF-002"}},
			func(e *Event) {
				e.Actor.Via = ViaInference
				e.Cause = &Cause{RuleID: "sh.raci:RACIDINF-001", EventID: id2}
			}},
		"entry-rejected": {TypeEntry, EntryPayload{Op: EntryRemove, Target: Target{Activity: "deliver", Party: "github:bob", Resource: ref}, Before: "R", After: ""},
			func(e *Event) {
				e.Constraints = Constraints{"min-ra": Fail}
				e.Outcome = Outcome{Status: Rejected, Reason: ReasonConstraintViolation, Detail: "last R on deliver"}
			}},
		"resource": {TypeResource, ResourcePayload{Op: ResourceNew, Resource: model.Resource{ID: "audit-1", Type: "audit", Parent: &ref}}, nil},
		"resource-root": {TypeResource, ResourcePayload{Op: ResourceNew, Resource: model.Resource{ID: "billing", Type: "module"}},
			func(e *Event) { e.Seq = 1 }},
		"enable":   {TypeConstraint, ConstraintPayload{Constraint: "min-ra", Op: ConstraintEnable}, nil},
		"add-pair": {TypeConstraint, ConstraintPayload{Constraint: "separation-of-duties", Op: ConstraintAddPair, Params: json.RawMessage(`{"relation":"any","a":{"activity":"*","resource":{"realm":"com.example","id":"Acme"},"roles":"R"},"b":{"activity":"*","resource":{"type":"*"},"roles":"A"}}`)}, nil},
		"rule": {TypeRule, RulePayload{RuleID: "RACIMGT-001", Revision: 1, State: StateP, Transition: &Transition{From: StateA, To: StateP},
			Supersedes: "RACIMGT-000", Format: FormatRaci1, Body: body, BodyHash: bodyHash}, nil},
		"rule-imported": {TypeRule, RulePayload{RuleID: "sh.raci:RACIDMGT-001", Revision: 0, State: StateI, Format: FormatRaci1, Body: body, BodyHash: bodyHash},
			func(e *Event) { e.Actor.Via = ViaImport }},
		"pin": {TypePin, PinPayload{Op: PinSet, DependencyRealm: "sh.raci", Version: "1.0.5", Digest: someHash}, nil},
		"revert": {TypeRevert, RevertPayload{Removed: "eyJyYWNpIjo=", Abandoned: id2},
			func(e *Event) { e.Actor.Via = ViaAgent }},
		"commit": {TypeCommit, CommitPayload{Events: []string{id2}, Reads: Reads{"com": {Seq: 0, Hash: digest.Zero}, "com.example.sub": {Seq: 4, Hash: someHash}},
			Findings: []Finding{{Code: "no-matching-rule", Detail: "audit-1"}}}, nil},
		"commit-empty-reads": {TypeCommit, CommitPayload{Events: []string{id2}},
			func(e *Event) { e.Outcome = Outcome{Status: Rejected, Reason: ReasonInvalidChange} }},
	}
	out := map[string]*Event{}
	for label, s := range specs {
		e := envelope(s.typ)
		if err := e.SetPayload(s.payload); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		if s.edit != nil {
			s.edit(e)
		}
		prev := someHash
		if e.Seq == 1 {
			prev = digest.Zero
		}
		if err := e.Seal(prev); err != nil {
			t.Fatalf("%s: %v", label, err)
		}
		out[label] = e
	}
	return out
}

func mustLine(t *testing.T, e *Event) []byte {
	t.Helper()
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func TestLineIsCanonicalAndCarriesTheEnvelope(t *testing.T) {
	for label, e := range samples(t) {
		line := mustLine(t, e)
		again, err := canonical.Transform(line)
		if err != nil || !bytes.Equal(again, line) {
			t.Errorf("%s: line is not canonical: %s", label, line)
		}
		if !bytes.HasPrefix(line, []byte(`{"actor":`)) || !bytes.Contains(line, []byte(`"raci":"1"`)) ||
			!bytes.Contains(line, []byte(`"constraints":{`)) || !bytes.Contains(line, []byte(`"hash":"blake3:`)) {
			t.Errorf("%s: envelope members missing: %s", label, line)
		}
	}
}

func TestConstraintsAndReadsAreAlwaysObjects(t *testing.T) {
	s := samples(t)
	if line := mustLine(t, s["pin"]); !bytes.Contains(line, []byte(`"constraints":{}`)) {
		t.Errorf("nil constraints must be {}: %s", line)
	}
	if line := mustLine(t, s["commit-empty-reads"]); !bytes.Contains(line, []byte(`"reads":{}`)) || bytes.Contains(line, []byte(`findings`)) {
		t.Errorf("nil reads must be {}, no findings member: %s", line)
	}
	if line := mustLine(t, s["entry"]); !bytes.Contains(line, []byte(`"constraints":{"min-ra":"pass","single-responsible":"pass"}`)) {
		t.Errorf("constraints map: %s", line)
	}
	if line := mustLine(t, s["entry"]); bytes.Contains(line, []byte(`"cause"`)) || !bytes.Contains(line, []byte(`"outcome":{"status":"applied"}`)) {
		t.Errorf("optional members present: %s", line)
	}
}

// TestHashCoversTheLineWithoutHash recomputes the hash independently of the
// event struct: blake3 over the canonical line with the hash member removed.
func TestHashCoversTheLineWithoutHash(t *testing.T) {
	for label, e := range samples(t) {
		line := mustLine(t, e)
		var m map[string]json.RawMessage
		if err := json.Unmarshal(line, &m); err != nil {
			t.Fatal(err)
		}
		delete(m, "hash")
		raw, _ := json.Marshal(m)
		c, err := canonical.Transform(raw)
		if err != nil {
			t.Fatal(err)
		}
		if want := digest.Sum(c); e.Hash != want {
			t.Errorf("%s: hash %s, want %s", label, e.Hash, want)
		}
		if got, err := HashLine(line); err != nil || got != e.Hash {
			t.Errorf("%s: HashLine = %s, %v", label, got, err)
		}
	}
}

func TestHashLineHandlesEscapesAndNonBMP(t *testing.T) {
	e := samples(t)["entry"]
	e.Actor.Party = `github:<a&b>"\😀` + " "
	if err := e.Seal(someHash); err != nil {
		t.Fatal(err)
	}
	line := mustLine(t, e)
	if !bytes.Contains(line, []byte("<a&b>")) || !bytes.Contains(line, []byte("😀")) {
		t.Errorf("canonical form must not escape these: %s", line)
	}
	if got, err := HashLine(line); err != nil || got != e.Hash {
		t.Errorf("HashLine = %s, %v; want %s", got, err, e.Hash)
	}
	if _, err := Parse(line); err != nil {
		t.Errorf("Parse: %v", err)
	}
}

func TestHashChangesWithContent(t *testing.T) {
	e := samples(t)["entry"]
	h := e.Hash
	e.Seq = 3
	if err := e.Seal(someHash); err != nil || e.Hash == h {
		t.Errorf("hash did not change with seq: %v", err)
	}
	if err := e.Seal(digest.Sum([]byte("other"))); err != nil || e.Hash == h {
		t.Errorf("hash did not change with prev_hash: %v", err)
	}
}

func TestParseRoundTrip(t *testing.T) {
	for label, e := range samples(t) {
		line := mustLine(t, e)
		got, err := Parse(line)
		if err != nil {
			t.Errorf("%s: %v", label, err)
			continue
		}
		if back := mustLine(t, &got); !bytes.Equal(back, line) {
			t.Errorf("%s: round trip\n got %s\nwant %s", label, back, line)
		}
		p, err := got.DecodePayload()
		if err != nil || p == nil {
			t.Errorf("%s: DecodePayload: %v", label, err)
		}
	}
}

func TestParseHeaderAcceptsAnyVersion(t *testing.T) {
	line := mutate(t, mustLine(t, samples(t)["pin"]), func(m map[string]any) {
		m["raci"] = "2"
		m["future"] = true
	})
	h, err := ParseHeader(line)
	if err != nil || h.Raci != "2" || h.Seq != 2 || h.PrevHash != someHash || !h.Hash.Valid() {
		t.Errorf("header: %+v %v", h, err)
	}
	if _, err := Parse(line); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("Parse of version 2: %v", err)
	}
	for _, bad := range []string{`{}`, `{"raci":"1"}`, `[]`, `{"hash":"x","prev_hash":"y","raci":"1","seq":1}`, ` {"raci":"1"}`} {
		if _, err := ParseHeader([]byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("ParseHeader(%s) = %v, want ErrInvalid", bad, err)
		}
	}
}

func TestTimestamp(t *testing.T) {
	at := time.Date(2026, 11, 21, 11, 0, 0, 123456789, time.FixedZone("CET", 3600))
	if got := Timestamp(at); got != "2026-11-21T10:00:00.123Z" {
		t.Errorf("Timestamp = %s", got)
	}
}

func TestSetPayloadError(t *testing.T) {
	var e Event
	if err := e.SetPayload(make(chan int)); err == nil {
		t.Error("want error")
	}
}

// mutate decodes line, applies f, and returns the canonical line again.
func mutate(t *testing.T, line []byte, f func(map[string]any)) []byte {
	t.Helper()
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var m map[string]any
	if err := dec.Decode(&m); err != nil {
		t.Fatal(err)
	}
	f(m)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	out, err := canonical.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// withBody replaces a rule's body and keeps its body_hash consistent, so only
// the body's content can make the event invalid.
func withBody(body string) func(map[string]any) {
	return func(m map[string]any) {
		var b any
		if err := json.Unmarshal([]byte(body), &b); err != nil {
			panic(err)
		}
		h, err := BodyHash(json.RawMessage(body))
		if err != nil {
			panic(err)
		}
		payloadOf(m)["body"] = b
		payloadOf(m)["body_hash"] = string(h)
	}
}

func payloadOf(m map[string]any) map[string]any { return m["payload"].(map[string]any) }

// rejection is a line that is not a valid version 1 event. bySchema is true
// when the schema alone rejects it too; the others break rules that only the
// spec text states (canonical form, body_hash, reads of the own realm).
type rejection struct {
	label    string
	sample   string
	f        func(m map[string]any)
	raw      func(line []byte) []byte
	bySchema bool
}

func rejections() []rejection {
	set := func(k string, v any) func(map[string]any) { return func(m map[string]any) { m[k] = v } }
	pset := func(k string, v any) func(map[string]any) { return func(m map[string]any) { payloadOf(m)[k] = v } }
	pdel := func(k string) func(map[string]any) { return func(m map[string]any) { delete(payloadOf(m), k) } }
	return []rejection{
		{label: "unknown envelope member", sample: "entry", f: set("extra", 1), bySchema: true},
		{label: "unknown payload member", sample: "entry", f: pset("extra", 1), bySchema: true},
		{label: "missing hash", sample: "entry", f: func(m map[string]any) { delete(m, "hash") }, bySchema: true},
		{label: "missing constraints", sample: "pin", f: func(m map[string]any) { delete(m, "constraints") }, bySchema: true},
		{label: "raci missing", sample: "entry", f: func(m map[string]any) { delete(m, "raci") }, bySchema: true},
		{label: "raci with leading zero", sample: "entry", f: set("raci", "01"), bySchema: true},
		{label: "raci as a number", sample: "entry", f: set("raci", 1), bySchema: true},
		{label: "unknown type", sample: "entry", f: set("type", "note"), bySchema: true},
		{label: "seq 0", sample: "entry", f: set("seq", 0), bySchema: true},
		{label: "seq 1 with a non-zero prev_hash", sample: "entry", f: set("seq", 1), bySchema: true},
		{label: "seq 2 with the zero prev_hash", sample: "entry", f: set("prev_hash", string(digest.Zero)), bySchema: true},
		{label: "id not a UUIDv7", sample: "entry", f: set("id", "01938a2e-7b2c-4def-8abc-0123456789a1"), bySchema: true},
		{label: "uppercase change_id", sample: "entry", f: set("change_id", strings.ToUpper(change)), bySchema: true},
		{label: "ts without milliseconds", sample: "entry", f: set("ts", "2026-11-21T10:00:00Z"), bySchema: true},
		{label: "realm not a realm id", sample: "entry", f: set("realm", "Com.Example"), bySchema: true},
		{label: "via unknown", sample: "entry", f: func(m map[string]any) { m["actor"].(map[string]any)["via"] = "cron" }, bySchema: true},
		{label: "party empty", sample: "entry", f: func(m map[string]any) { m["actor"].(map[string]any)["party"] = "" }, bySchema: true},
		{label: "cause without inference", sample: "entry", f: set("cause", map[string]any{"rule_id": "RACIINF-001", "event_id": id2}), bySchema: true},
		{label: "inference without cause", sample: "entry-inferred", f: func(m map[string]any) { delete(m, "cause") }, bySchema: true},
		{label: "constraint result passed", sample: "entry", f: set("constraints", map[string]any{"min-ra": "passed"}), bySchema: true},
		{label: "unknown constraint name", sample: "entry", f: set("constraints", map[string]any{"strict": "pass"}), bySchema: true},
		{label: "applied with a fail", sample: "entry", f: set("constraints", map[string]any{"min-ra": "fail"}), bySchema: true},
		{label: "repeated constraint name", sample: "entry", bySchema: false, raw: func(l []byte) []byte {
			return bytes.Replace(l, []byte(`{"min-ra":"pass"`), []byte(`{"min-ra":"pass","min-ra":"pass"`), 1)
		}},
		{label: "insignificant whitespace", sample: "entry", bySchema: false, raw: func(l []byte) []byte {
			return bytes.Replace(l, []byte(`"raci":"1"`), []byte(`"raci": "1"`), 1)
		}},
		{label: "rejected without reason", sample: "entry-rejected", f: func(m map[string]any) {
			o := m["outcome"].(map[string]any)
			delete(o, "reason")
			delete(o, "detail")
		}, bySchema: true},
		{label: "applied with a reason", sample: "entry", f: set("outcome", map[string]any{"status": "applied", "reason": "invalid-change"}), bySchema: true},
		{label: "applied with a detail", sample: "entry", f: set("outcome", map[string]any{"status": "applied", "detail": "x"}), bySchema: true},
		{label: "empty detail", sample: "entry-rejected", f: func(m map[string]any) { m["outcome"].(map[string]any)["detail"] = "" }, bySchema: true},
		{label: "unknown reason", sample: "entry-rejected", f: func(m map[string]any) { m["outcome"].(map[string]any)["reason"] = "nope" }, bySchema: true},

		{label: "entry remove keeps a role", sample: "entry-rejected", f: pset("after", "R"), bySchema: true},
		{label: "entry roles out of order", sample: "entry", f: pset("after", "RA"), bySchema: true},
		{label: "entry target resource is a bare id", sample: "entry", f: func(m map[string]any) {
			payloadOf(m)["target"].(map[string]any)["resource"] = "billing"
		}, bySchema: true},
		{label: "entry activity not kebab-case", sample: "entry", f: func(m map[string]any) {
			payloadOf(m)["target"].(map[string]any)["activity"] = "Deliver"
		}, bySchema: true},
		{label: "entry conflict half", sample: "entry-inferred", f: pset("conflict", map[string]any{"kept": "RACIINF-001"}), bySchema: true},
		{label: "entry op unknown", sample: "entry", f: pset("op", "set"), bySchema: true},

		{label: "resource with a payload realm", sample: "resource", f: pset("realm", "com.example"), bySchema: true},
		{label: "resource parent a bare id", sample: "resource", f: func(m map[string]any) {
			payloadOf(m)["resource"].(map[string]any)["parent"] = "billing"
		}, bySchema: true},
		{label: "resource type missing", sample: "resource", f: func(m map[string]any) {
			delete(payloadOf(m)["resource"].(map[string]any), "type")
		}, bySchema: true},

		{label: "enable separation-of-duties", sample: "enable", f: pset("constraint", "separation-of-duties"), bySchema: true},
		{label: "enable with params", sample: "enable", f: pset("params", map[string]any{}), bySchema: true},
		{label: "add-pair without params", sample: "add-pair", f: pdel("params"), bySchema: true},
		{label: "add-pair on min-ra", sample: "add-pair", f: pset("constraint", "min-ra"), bySchema: true},
		{label: "add-pair params not an object", sample: "add-pair", f: pset("params", "x"), bySchema: true},

		{label: "rule transition.to differs from state", sample: "rule", f: pset("transition", map[string]any{"from": "A", "to": "I"}), bySchema: true},
		{label: "rule format raci/2", sample: "rule", f: pset("format", "raci/2"), bySchema: true},
		{label: "rule negative revision", sample: "rule", f: pset("revision", -1), bySchema: true},
		{label: "rule state unknown", sample: "rule", f: pset("state", "X"), bySchema: true},
		{label: "rule body not an object", sample: "rule", f: pset("body", "x"), bySchema: true},
		{label: "rule body_hash does not match body", sample: "rule", f: pset("body_hash", string(someHash)), bySchema: false},
		{label: "imported rule with a transition", sample: "rule-imported", f: pset("transition", map[string]any{"from": "P", "to": "I"}), bySchema: true},
		{label: "imported rule in state D", sample: "rule-imported", f: pset("state", "D"), bySchema: true},
		{label: "qualified rule not imported", sample: "rule-imported", f: func(m map[string]any) { m["actor"].(map[string]any)["via"] = "user" }, bySchema: true},

		{label: "imported rule with a selector", sample: "rule-imported", f: withBody(`{"kind":"inference","name":"audit-from-module","target-type":"audit","operation":"new","actions":[{"action":"map","source-type":"module","from-role":"R","to-role":"A"}],"selector":{"realm":"sh.raci","id":"billing"}}`), bySchema: true},
		{label: "imported pair side names a resource", sample: "rule-imported", f: withBody(`{"kind":"conflict-pair","name":"no-self-publish","pair":{"relation":"any","a":{"activity":"*","resource":{"realm":"sh.raci","id":"Acme"},"roles":"R"},"b":{"activity":"*","resource":{"type":"*"},"roles":"A"}}}`), bySchema: true},
		{label: "pin without digest", sample: "pin", f: pdel("digest"), bySchema: true},
		{label: "pin version not semver", sample: "pin", f: pset("version", "1.0"), bySchema: true},
		{label: "pin op unknown", sample: "pin", f: pset("op", "unset"), bySchema: true},

		{label: "revert with neither member", sample: "revert", f: func(m map[string]any) { m["payload"] = map[string]any{} }, bySchema: true},
		{label: "revert removed not base64", sample: "revert", f: pset("removed", "e!=="), bySchema: true},
		{label: "revert rejected", sample: "revert", f: set("outcome", map[string]any{"status": "rejected", "reason": "invalid-change"}), bySchema: true},
		{label: "revert by import", sample: "revert", f: func(m map[string]any) {
			m["actor"].(map[string]any)["via"] = "import"
		}, bySchema: true},
		{label: "revert evaluates a constraint", sample: "revert", f: set("constraints", map[string]any{"min-ra": "pass"}), bySchema: true},

		{label: "commit without reads", sample: "commit", f: pdel("reads"), bySchema: true},
		{label: "commit without events", sample: "commit", f: pset("events", []any{}), bySchema: true},
		{label: "commit repeats an event", sample: "commit", f: pset("events", []any{id2, id2}), bySchema: true},
		{label: "commit with empty findings", sample: "commit", f: pset("findings", []any{}), bySchema: true},
		{label: "commit finding code unknown", sample: "commit", f: pset("findings", []any{map[string]any{"code": "x", "detail": ""}}), bySchema: true},
		{label: "commit with change_id in payload", sample: "commit", f: pset("change_id", change), bySchema: true},
		{label: "commit reads seq 0 with a hash", sample: "commit", f: pset("reads", map[string]any{"com": map[string]any{"seq": 0, "hash": string(someHash)}}), bySchema: true},
		{label: "commit reads its own realm", sample: "commit", f: pset("reads", map[string]any{"com.example": map[string]any{"seq": 1, "hash": string(someHash)}}), bySchema: false},
	}
}

func TestParseRejectsInvalidEvents(t *testing.T) {
	s := samples(t)
	for _, r := range rejections() {
		line := mustLine(t, s[r.sample])
		if r.f != nil {
			line = mutate(t, line, r.f)
		}
		if r.raw != nil {
			line = r.raw(line)
		}
		if _, err := Parse(line); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: Parse = %v, want ErrInvalid", r.label, err)
		}
	}
}

// TestHashIsBlake3OfTheLineBytesWithoutHash checks the definition on raw
// bytes, without the JSON or canonical code paths that Seal and HashLine
// share: in a canonical line, hash sorts after constraints and before id, so
// removing `"hash":"<digest>",` leaves exactly the bytes that are hashed.
func TestHashIsBlake3OfTheLineBytesWithoutHash(t *testing.T) {
	all := samples(t)
	escaped := samples(t)["entry"]
	escaped.Actor.Party = `github:<a&b>"\😀` + " "
	if err := escaped.Seal(someHash); err != nil {
		t.Fatal(err)
	}
	all["escaped"] = escaped
	for label, e := range all {
		line := mustLine(t, e)
		member := []byte(`"hash":"` + string(e.Hash) + `",`)
		if bytes.Count(line, member) != 1 {
			t.Fatalf("%s: hash member not found once in %s", label, line)
		}
		if got := digest.Sum(bytes.Replace(line, member, nil, 1)); got != e.Hash {
			t.Errorf("%s: hash %s, blake3 of the line without it %s", label, e.Hash, got)
		}
	}
}

// golden is a hand-written version 1 line. Its hash must never change: a
// change here re-hashes every existing log.
const golden = `{"actor":{"party":"github:alice","via":"user"},"change_id":"01938a2e-7b2c-7def-aabc-0123456789c1","constraints":{},` +
	`"hash":"blake3:a486df3249858843a6d973bd2d538deb03e8625fe78bc4bf4ffc6383a117d0dc",` +
	`"id":"01938a2e-7b2c-7def-8abc-0123456789a1","outcome":{"status":"applied"},` +
	`"payload":{"dependency_realm":"sh.raci","digest":"blake3:af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262","op":"set","version":"1.0.5"},` +
	`"prev_hash":"blake3:0000000000000000000000000000000000000000000000000000000000000000","raci":"1","realm":"com.example","seq":1,"ts":"2026-11-21T10:00:00.000Z","type":"pin"}`

func TestGoldenLine(t *testing.T) {
	if _, err := Parse([]byte(golden)); err != nil {
		t.Fatal(err)
	}
	if h, err := HashLine([]byte(golden)); err != nil || h != "blake3:a486df3249858843a6d973bd2d538deb03e8625fe78bc4bf4ffc6383a117d0dc" {
		t.Fatalf("HashLine = %s, %v", h, err)
	}
	e := &Event{Raci: FormatVersion, ID: "01938a2e-7b2c-7def-8abc-0123456789a1", Seq: 1, TS: ts, Realm: "com.example", Type: TypePin,
		ChangeID: change, Actor: Actor{Party: "github:alice", Via: ViaUser}, Outcome: Outcome{Status: Applied}}
	// The blake3 of empty input, a published test value.
	if err := e.SetPayload(PinPayload{Op: PinSet, DependencyRealm: "sh.raci", Version: "1.0.5", Digest: digest.Sum(nil)}); err != nil {
		t.Fatal(err)
	}
	if err := e.Seal(digest.Zero); err != nil {
		t.Fatal(err)
	}
	if line := mustLine(t, e); string(line) != golden {
		t.Errorf("sealed line\n got %s\nwant %s", line, golden)
	}
}
