package eventlog

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/event"
)

// pinEvent returns a valid, unsealed pin event; Append sets seq and hashes.
func pinEvent(version string) *event.Event {
	e := &event.Event{
		Raci: event.FormatVersion, ID: "01938a2e-7b2c-7def-8abc-0123456789a1", TS: "2026-11-21T10:00:00.000Z",
		Realm: "com.example", Type: event.TypePin, ChangeID: "01938a2e-7b2c-7def-aabc-0123456789c1",
		Actor: event.Actor{Party: "github:alice", Via: event.ViaUser}, Outcome: event.Outcome{Status: event.Applied},
	}
	if err := e.SetPayload(event.PinPayload{Op: event.PinSet, DependencyRealm: "sh.raci", Version: version, Digest: digest.Sum([]byte(version))}); err != nil {
		panic(err)
	}
	return e
}

func newLog(t *testing.T) *Log {
	t.Helper()
	return Open(filepath.Join(t.TempDir(), FileName))
}

// sealed returns the line of e sealed at seq after prev.
func sealed(t *testing.T, e *event.Event, seq uint64, prev digest.Digest) []byte {
	t.Helper()
	e.Seq = seq
	if err := e.Seal(prev); err != nil {
		t.Fatal(err)
	}
	line, err := e.Line()
	if err != nil {
		t.Fatal(err)
	}
	return line
}

func writeLines(t *testing.T, l *Log, lines ...[]byte) {
	t.Helper()
	var b bytes.Buffer
	for _, line := range lines {
		b.Write(line)
		b.WriteByte('\n')
	}
	if err := os.WriteFile(l.Path(), b.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
}

func codes(ps []Problem) []Code {
	var out []Code
	for _, p := range ps {
		out = append(out, p.Code)
	}
	return out
}

func wantCodes(t *testing.T, got []Problem, want ...Code) {
	t.Helper()
	g := codes(got)
	if len(g) != len(want) {
		t.Fatalf("problems %v, want %v (%+v)", g, want, got)
	}
	for i := range want {
		if g[i] != want[i] {
			t.Fatalf("problems %v, want %v (%+v)", g, want, got)
		}
	}
}

func TestMissingLogIsEmpty(t *testing.T) {
	r, err := newLog(t).Read()
	if err != nil || len(r.Events) != 0 || len(r.Problems) != 0 || r.Head != event.EmptyHead || !r.Intact() {
		t.Fatalf("empty log: %+v %v", r, err)
	}
}

func TestAppendChainsAndReadsBack(t *testing.T) {
	l := newLog(t)
	if err := l.Append(pinEvent("1.0.0")); err != nil {
		t.Fatal(err)
	}
	if err := l.Append(pinEvent("1.0.1"), pinEvent("1.0.2")); err != nil {
		t.Fatal(err)
	}
	r, err := l.Read()
	if err != nil || !r.Intact() || len(r.Events) != 3 {
		t.Fatalf("read: %+v %v", r, err)
	}
	ev := r.Events
	if ev[0].Seq != 1 || ev[0].PrevHash != digest.Zero || ev[1].PrevHash != ev[0].Hash || ev[2].PrevHash != ev[1].Hash || ev[2].Seq != 3 {
		t.Fatalf("chain not linked: %+v", ev)
	}
	if r.Head != (event.Head{Seq: 3, Hash: ev[2].Hash}) {
		t.Errorf("head %+v", r.Head)
	}
	for i, h := range r.Heads {
		if h != (event.Head{Seq: ev[i].Seq, Hash: ev[i].Hash}) || len(r.Heads) != 3 {
			t.Errorf("heads %+v", r.Heads)
		}
	}
	data, _ := os.ReadFile(l.Path())
	lines := bytes.Split(bytes.TrimSuffix(data, []byte("\n")), []byte("\n"))
	if !bytes.HasSuffix(data, []byte("\n")) || len(lines) != 3 {
		t.Fatalf("file layout: %q", data)
	}
	for _, line := range lines {
		if c, err := canonical.Transform(line); err != nil || !bytes.Equal(c, line) {
			t.Errorf("line not canonical: %s", line)
		}
	}
}

func TestAppendOfNothingWritesNothing(t *testing.T) {
	l := newLog(t)
	if err := l.Append(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(l.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Error("an empty append must not create the log")
	}
}

func TestAppendRejectsAnInvalidEvent(t *testing.T) {
	l := newLog(t)
	bad := pinEvent("1.0")
	if err := l.Append(pinEvent("1.0.0"), bad); !errors.Is(err, event.ErrInvalid) {
		t.Fatalf("want ErrInvalid, got %v", err)
	}
	if _, err := os.Stat(l.Path()); !errors.Is(err, os.ErrNotExist) {
		t.Error("nothing may be written when one event of the change is invalid")
	}
}

func TestCheckDetectsTamperedContent(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	b := sealed(t, pinEvent("1.0.1"), 2, h1)
	forged := bytes.Replace(b, []byte(`"1.0.1"`), []byte(`"9.0.1"`), 1)
	writeLines(t, l, a, forged)
	r, err := l.Read()
	if err != nil {
		t.Fatal(err)
	}
	wantCodes(t, r.Problems, HashMismatch)
	if r.Problems[0].Line != 2 || len(r.Events) != 1 || r.Intact() {
		t.Errorf("%+v", r)
	}
}

func TestCheckDetectsBrokenLink(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	b := sealed(t, pinEvent("1.0.1"), 2, digest.Sum([]byte("elsewhere")))
	writeLines(t, l, a, b)
	r, _ := l.Read()
	wantCodes(t, r.Problems, HashMismatch)
	if r.Problems[0].Line != 2 {
		t.Errorf("%+v", r.Problems)
	}
}

// Only the first hash or link mismatch is reported, but seq is checked
// along the whole log (SPEC.md section 4.2, RACIAUD-038 r2). A line that is
// not an event has no seq.
func TestCheckChecksSeqPastAHashMismatch(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	b := sealed(t, pinEvent("1.0.1"), 2, h1)
	forged := bytes.Replace(b, []byte(`"1.0.1"`), []byte(`"9.0.1"`), 1)
	h2, _ := event.HashLine(b)
	c := sealed(t, pinEvent("1.0.2"), 3, h2)
	e := sealed(t, pinEvent("1.0.4"), 5, digest.Sum([]byte("elsewhere")))
	writeLines(t, l, a, forged, []byte("not json"), c, e)
	r, _ := l.Read()
	wantCodes(t, r.Problems, HashMismatch, SeqMismatch)
	if r.Problems[0].Line != 2 || r.Problems[1].Line != 5 {
		t.Errorf("%+v", r.Problems)
	}
	if len(r.Events) != 1 || len(r.Heads) != 1 || r.Head.Seq != 1 {
		t.Errorf("events past the mismatch: %+v", r)
	}
}

// A removed event is detected by seq even where the chain was re-linked.
func TestCheckDetectsSeqGapInARelinkedChain(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	c := sealed(t, pinEvent("1.0.2"), 3, h1)
	writeLines(t, l, a, c)
	r, _ := l.Read()
	wantCodes(t, r.Problems, SeqMismatch)
	if r.Problems[0].Line != 2 || len(r.Events) != 2 {
		t.Errorf("%+v", r)
	}
}

func TestCheckDetectsSeqRepeat(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	b := sealed(t, pinEvent("1.0.1"), 1, h1)
	writeLines(t, l, a, b)
	r, _ := l.Read()
	// seq 1 with a non-zero prev_hash is also not a valid version 1 event.
	wantCodes(t, r.Problems, SeqMismatch, HashMismatch)
}

func TestTornLastLine(t *testing.T) {
	l := newLog(t)
	if err := l.Append(pinEvent("1.0.0")); err != nil {
		t.Fatal(err)
	}
	r, _ := l.Read()
	whole := sealed(t, pinEvent("1.0.1"), 2, r.Head.Hash)
	f, err := os.OpenFile(l.Path(), os.O_APPEND|os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	// A complete event without its line feed is still torn.
	if _, err := f.Write(whole); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	r, err = l.Read()
	if err != nil {
		t.Fatal(err)
	}
	wantCodes(t, r.Problems, TornLine)
	if len(r.Events) != 1 || r.Head.Seq != 1 || !bytes.Equal(r.Torn, whole) {
		t.Errorf("%+v", r)
	}
	if err := l.Append(pinEvent("1.0.2")); !errors.Is(err, ErrDamaged) {
		t.Fatalf("append to a torn log: %v", err)
	}
	if data, _ := os.ReadFile(l.Path()); !bytes.HasSuffix(data, whole) {
		t.Error("a refused append must not write")
	}
}

func TestBlankLineAndRepeatedMemberAreHashMismatches(t *testing.T) {
	for name, middle := range map[string][]byte{
		"blank":    {},
		"repeated": []byte(`{"raci":"1","raci":"1"}`),
		"bom":      []byte("\uFEFF{}"),
	} {
		l := newLog(t)
		a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
		writeLines(t, l, a, middle)
		r, _ := l.Read()
		wantCodes(t, r.Problems, HashMismatch)
		if r.Problems[0].Line != 2 {
			t.Errorf("%s: %+v", name, r.Problems)
		}
	}
}

// sealRaw chains an arbitrary event object, as a later format version would.
func sealRaw(t *testing.T, m map[string]any, seq uint64, prev digest.Digest) []byte {
	t.Helper()
	m["seq"], m["prev_hash"] = seq, string(prev)
	delete(m, "hash")
	raw, _ := json.Marshal(m)
	line, err := canonical.Transform(raw)
	if err != nil {
		t.Fatal(err)
	}
	h, err := event.HashLine(line)
	if err != nil {
		t.Fatal(err)
	}
	m["hash"] = string(h)
	raw, _ = json.Marshal(m)
	line, _ = canonical.Transform(raw)
	return line
}

func TestUnsupportedVersionIsReportedOnceAndTheChainStillChecked(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	b := sealRaw(t, map[string]any{"raci": "2", "novel": true}, 2, h1)
	h2, _ := event.HashLine(b)
	c := sealRaw(t, map[string]any{"raci": "2"}, 3, h2)
	h3, _ := event.HashLine(c)
	d := bytes.Replace(sealRaw(t, map[string]any{"raci": "2", "x": 1}, 4, h3), []byte(`"x":1`), []byte(`"x":2`), 1)
	writeLines(t, l, a, b, c, d)
	r, _ := l.Read()
	wantCodes(t, r.Problems, UnsupportedVersion, HashMismatch)
	if r.Problems[0].Line != 2 || r.Problems[1].Line != 4 || len(r.Events) != 1 || r.Head.Seq != 3 {
		t.Errorf("%+v", r)
	}
	// The heads of lines of any version chain, up to the mismatch.
	if len(r.Heads) != 3 || r.Heads[1] != (event.Head{Seq: 2, Hash: h2}) || r.Heads[2] != r.Head {
		t.Errorf("heads %+v", r.Heads)
	}
	if err := l.Append(pinEvent("1.0.1")); !errors.Is(err, ErrDamaged) {
		t.Errorf("append to a log of another version: %v", err)
	}
}

func TestInvalidVersion1EventIsHashMismatch(t *testing.T) {
	l := newLog(t)
	a := sealed(t, pinEvent("1.0.0"), 1, digest.Zero)
	h1, _ := event.HashLine(a)
	var m map[string]any
	_ = json.Unmarshal(sealed(t, pinEvent("1.0.1"), 2, h1), &m)
	m["extra"] = 1
	writeLines(t, l, a, sealRaw(t, m, 2, h1))
	r, _ := l.Read()
	wantCodes(t, r.Problems, HashMismatch)
}

func TestReadAndAppendErrors(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	// A directory cannot be read as a file on any OS. A path under a file
	// is not used for reading: Windows reports it as not found, which reads
	// as a missing, so empty, log.
	if _, err := Open(t.TempDir()).Read(); err == nil {
		t.Error("want a read error on a directory")
	}
	if err := Open(filepath.Join(file, FileName)).Append(pinEvent("1.0.0")); err == nil {
		t.Error("want an append error under a file")
	}
}
