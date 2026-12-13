package verify

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
)

func TestEverySeverityIsSet(t *testing.T) {
	for _, c := range []Code{HashMismatch, SeqMismatch, TornLine, UnsupportedVersion, ViewMismatch, StaleView,
		UnrecordedRule, IncompleteChange, NoMatchingRule, DescendantViolation} {
		if DefaultSeverity[c] == "" {
			t.Errorf("no severity for %q", c)
		}
	}
}

func pin() *event.Event {
	e := &event.Event{
		Raci: event.FormatVersion, ID: "01938a2e-7b2c-7def-8abc-0123456789a1", TS: "2026-11-21T10:00:00.000Z",
		Realm: "com.example", Type: event.TypePin, ChangeID: "01938a2e-7b2c-7def-aabc-0123456789c1",
		Actor: event.Actor{Party: "github:alice", Via: event.ViaUser}, Outcome: event.Outcome{Status: event.Applied},
	}
	_ = e.SetPayload(event.PinPayload{Op: event.PinSet, DependencyRealm: "sh.raci", Version: "1.0.5", Digest: digest.Sum(nil)})
	return e
}

func TestLog(t *testing.T) {
	log := eventlog.Open(filepath.Join(t.TempDir(), eventlog.FileName))
	r, err := Log("com.example", log)
	if err != nil || r.HasErrors() || r.LogHead != eventlog.EmptyHead {
		t.Fatalf("empty log: %+v %v", r, err)
	}
	if err := log.Append(pin()); err != nil {
		t.Fatal(err)
	}
	r, _ = Log("com.example", log)
	if r.HasErrors() || r.LogHead.Seq != 1 {
		t.Fatalf("one event: %+v", r)
	}

	data, _ := os.ReadFile(log.Path())
	if err := os.WriteFile(log.Path(), append(data, []byte(`{"raci":"1"}`)...), 0o644); err != nil {
		t.Fatal(err)
	}
	r, _ = Log("com.example", log)
	if !r.HasErrors() || len(r.Findings) != 1 || r.Findings[0].Code != TornLine || r.Findings[0].Realm != "com.example" {
		t.Errorf("torn: %+v", r)
	}

	if err := os.WriteFile(log.Path(), []byte("nope\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	r, err = Log("com.example", log)
	if err != nil || len(r.Findings) != 1 || r.Findings[0].Code != HashMismatch || r.Findings[0].Severity != Error {
		t.Errorf("not an event: %+v %v", r, err)
	}
}

func TestLogReadError(t *testing.T) {
	file := filepath.Join(t.TempDir(), "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Log("com.example", eventlog.Open(filepath.Join(file, eventlog.FileName))); err == nil {
		t.Error("want a read error")
	}
}
