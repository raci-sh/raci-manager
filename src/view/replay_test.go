package view

import (
	"fmt"
	"strings"
	"testing"

	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/model"
)

func marshal(t *testing.T, v View) string {
	t.Helper()
	b, err := v.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func codes(r Result) string {
	var cs []string
	for _, p := range r.Problems {
		cs = append(cs, fmt.Sprintf("%s@%d", p.Code, p.Seq))
	}
	return strings.Join(cs, ",")
}

// wantProblems checks the problems as code@seq, comma-separated.
func wantProblems(t *testing.T, r Result, want string) {
	t.Helper()
	if got := codes(r); got != want {
		t.Errorf("problems: got %q, want %q\n%+v", got, want, r.Problems)
	}
	if r.Replayable() != (want == "") {
		t.Errorf("Replayable() = %v", r.Replayable())
	}
}

func TestReplayEmpty(t *testing.T) {
	r := Replay(realm, nil, nil)
	wantProblems(t, r, "")
	if marshal(t, r.View) != marshal(t, Empty(realm)) {
		t.Errorf("empty log: %s", marshal(t, r.View))
	}
}

func TestReplayMaterialises(t *testing.T) {
	b := newLog(t)
	billing := own("billing")
	b.change(newRes("billing", "module", nil), newRes("audit-1", "audit", &billing))
	b.change(
		entry(event.EntryAdd, billing, "deliver", "github:bob", "", "AR"),
		entry(event.EntryAdd, billing, "deliver", "github:amy", "", "C"),
		entry(event.EntryAdd, own("audit-1"), "deliver", "github:amy", "", "I"),
	)
	b.change(entry(event.EntryUpdate, billing, "deliver", "github:amy", "C", "CI"))
	b.change(entry(event.EntryRemove, own("audit-1"), "deliver", "github:amy", "I", ""))
	b.rejected(entry(event.EntryAdd, billing, "deliver", "github:eve", "", "A"))
	b.change(enable("min-ra"), enable("single-accountable"))
	b.change(
		addPair(`{"a":{"activity":"*","resource":{"type":"*"},"roles":"R"},"b":{"activity":"*","resource":{"type":"*"},"roles":"A"},"relation":"same"}`),
		addPair(`{"a":{"activity":"*","resource":{"type":"*"},"roles":"A"},"b":{"activity":"*","resource":{"type":"*"},"roles":"R"},"relation":"same"}`),
	)
	b.change(rule(t, "RACIMGT-001", 1, event.StateP), rule(t, "RACIMGT-002", 0, event.StateD))
	b.change(pin("sh.raci", "1.0.5", digestA), rule(t, "sh.raci:RACIDMGT-001", 2, event.StateI))
	b.rejected(enable("one-role-per-party"))

	r := b.replay(nil)
	wantProblems(t, r, "")
	got := marshal(t, r.View)
	last := b.Events[len(b.Events)-1]
	bodyHash, _ := event.BodyHash(ruleBody)
	want := `{"constraints":{"enabled":["min-ra","separation-of-duties","single-accountable"],` +
		`"pairs":[{"a":{"activity":"*","resource":{"type":"*"},"roles":"A"},"b":{"activity":"*","resource":{"type":"*"},"roles":"R"},"relation":"same"}]},` +
		`"entries":[{"activity":"deliver","party":"github:amy","resource":{"id":"billing","realm":"com.example"},"roles":"CI"},` +
		`{"activity":"deliver","party":"github:bob","resource":{"id":"billing","realm":"com.example"},"roles":"AR"}],` +
		`"log":{"head_hash":"` + string(last.Hash) + `","head_seq":` + fmt.Sprint(last.Seq) + `},` +
		`"pins":{"sh.raci":{"digest":"` + string(digestA) + `","version":"1.0.5"}},` +
		`"raci":"1","realm":"com.example",` +
		`"resources":[{"id":"audit-1","parent":{"id":"billing","realm":"com.example"},"type":"audit"},{"id":"billing","type":"module"}],` +
		`"rules_in_force":[{"body_hash":"` + string(bodyHash) + `","revision":1,"rule_id":"RACIMGT-001"},` +
		`{"body_hash":"` + string(bodyHash) + `","revision":2,"rule_id":"sh.raci:RACIDMGT-001"}]}`
	if got != want {
		t.Errorf("view:\n%s\nwant:\n%s", got, want)
	}
	checkSchema(t, []byte(got))
	if again := marshal(t, b.replay(nil).View); again != got {
		t.Error("replay is not deterministic")
	}
}

func TestReplayRuleForce(t *testing.T) {
	b := newLog(t)
	b.change(rule(t, "RACIMGT-001", 1, event.StateP), rule(t, "RACIMGT-002", 1, event.StateI))
	b.change(pin("sh.raci", "1.0.5", digestA), rule(t, "sh.raci:A-001", 0, event.StateP), rule(t, "sh.raci:A-002", 0, event.StateP))
	b.change(pin("dev.other", "2.0.0", digestB), rule(t, "dev.other:B-001", 0, event.StateP))
	b.change(rule(t, "RACIMGT-002", 2, event.StateR))
	// A new version of sh.raci keeps A-002 only; dev.other and the own
	// rules are untouched.
	b.change(pin("sh.raci", "1.1.0", digestB), rule(t, "sh.raci:A-002", 1, event.StateI))
	r := b.replay(nil)
	wantProblems(t, r, "")
	var ids []string
	for _, rf := range r.View.RulesInForce {
		ids = append(ids, fmt.Sprintf("%s/%d", rf.RuleID, rf.Revision))
	}
	if got := strings.Join(ids, ","); got != "RACIMGT-001/1,dev.other:B-001/0,sh.raci:A-002/1" {
		t.Errorf("rules in force: %s", got)
	}
	if p := r.View.Pins["sh.raci"]; p.Version != "1.1.0" || p.Digest != digestB || len(r.View.Pins) != 2 {
		t.Errorf("pins: %+v", r.View.Pins)
	}
}

func TestReplayDelete(t *testing.T) {
	b := newLog(t)
	billing := own("billing")
	b.change(newRes("billing", "module", nil), newRes("other", "module", nil))
	b.change(
		entry(event.EntryAdd, billing, "review", "github:bob", "", "A"),
		entry(event.EntryAdd, billing, "deliver", "github:bob", "", "R"),
		entry(event.EntryAdd, billing, "deliver", "github:amy", "", "C"),
		entry(event.EntryAdd, own("other"), "deliver", "github:amy", "", "A"),
	)
	b.change(
		delRes("billing", "module", nil),
		entry(event.EntryRemove, billing, "deliver", "github:amy", "C", ""),
		entry(event.EntryRemove, billing, "deliver", "github:bob", "R", ""),
		entry(event.EntryRemove, billing, "review", "github:bob", "A", ""),
		entry(event.EntryRemove, own("other"), "deliver", "github:amy", "A", ""),
	)
	r := b.replay(nil)
	wantProblems(t, r, "")
	if len(r.View.Resources) != 1 || r.View.Resources[0].ID != "other" || len(r.View.Entries) != 0 {
		t.Errorf("after delete: %s", marshal(t, r.View))
	}

	// The id is never reused.
	b.change(newRes("billing", "module", nil))
	wantProblems(t, b.replay(nil), fmt.Sprintf("hash-mismatch@%d", len(b.Events)-1))
}

func TestReplayDeleteInvalid(t *testing.T) {
	billing := own("billing")
	setup := func(t *testing.T) *logBuilder {
		b := newLog(t)
		b.change(newRes("billing", "module", nil), newRes("child", "audit", &billing))
		b.change(
			entry(event.EntryAdd, billing, "deliver", "github:amy", "", "C"),
			entry(event.EntryAdd, billing, "deliver", "github:bob", "", "R"),
		)
		return b
	}
	rmAmy := entry(event.EntryRemove, billing, "deliver", "github:amy", "C", "")
	rmBob := entry(event.EntryRemove, billing, "deliver", "github:bob", "R", "")
	byAgent := rmBob
	byAgent.Edit = func(e *event.Event) { e.Actor.Via = event.ViaAgent }
	for _, c := range []struct {
		name string
		ds   []draft
		at   int // offset of the problem from the first event of the change
	}{
		{"missing removals", []draft{delRes("billing", "module", nil), rmAmy}, 0},
		{"removals out of order", []draft{delRes("billing", "module", nil), rmBob, rmAmy}, 1},
		{"removal by another actor", []draft{delRes("billing", "module", nil), rmAmy, byAgent}, 2},
		{"a removal too many", []draft{delRes("billing", "module", nil), rmAmy, rmBob, rmBob}, 3},
		{"delete not first", []draft{newRes("x", "module", nil), delRes("billing", "module", nil), rmAmy, rmBob}, 1},
		{"not live", []draft{delRes("nope", "module", nil)}, 0},
		{"other type", []draft{delRes("billing", "audit", nil), rmAmy, rmBob}, 0},
		{"other parent", []draft{delRes("billing", "module", &billing), rmAmy, rmBob}, 0},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := setup(t)
			first := len(b.Events) + 1
			b.change(c.ds...)
			wantProblems(t, b.replay(nil), fmt.Sprintf("hash-mismatch@%d", first+c.at))
		})
	}

	t.Run("leaves a child", func(t *testing.T) {
		b := setup(t)
		first := len(b.Events) + 1
		b.change(delRes("billing", "module", nil), rmAmy, rmBob)
		wantProblems(t, b.replay(nil), fmt.Sprintf("dangling-reference@%d", first))
	})
}

func TestReplayDangling(t *testing.T) {
	b := newLog(t)
	parent := model.ResourceRef{Realm: "com", ID: "root"}
	b.change(newRes("billing", "module", &parent))
	b.change(entry(event.EntryAdd, parent, "deliver", "github:bob", "", "R"))
	b.change(entry(event.EntryAdd, own("nope"), "deliver", "github:bob", "", "R"))
	wantProblems(t, b.replay(nil), "dangling-reference@1,dangling-reference@3,dangling-reference@5")

	ancestors := func(ref model.ResourceRef) bool { return ref == parent }
	wantProblems(t, b.replay(ancestors), "dangling-reference@5")
}

func TestReplayIncomplete(t *testing.T) {
	t.Run("at the end", func(t *testing.T) {
		b := newLog(t)
		b.change(newRes("billing", "module", nil))
		b.unfinished(newRes("audit", "audit", nil))
		r := b.replay(nil)
		wantProblems(t, r, "incomplete-change@3")
		if len(r.View.Resources) != 1 {
			t.Errorf("an unfinished change applied: %s", marshal(t, r.View))
		}
	})
	t.Run("before another change", func(t *testing.T) {
		b := newLog(t)
		b.unfinished(newRes("audit", "audit", nil))
		b.unfinished(newRes("audit2", "audit", nil))
		b.change(newRes("billing", "module", nil))
		wantProblems(t, b.replay(nil), "incomplete-change@1,incomplete-change@2")
	})
	t.Run("abandoned by a revert", func(t *testing.T) {
		b := newLog(t)
		cid, _ := b.unfinished(newRes("audit", "audit", nil))
		b.change(revert(cid))
		b.change(newRes("billing", "module", nil))
		r := b.replay(nil)
		wantProblems(t, r, "")
		if len(r.View.Resources) != 1 || r.View.Resources[0].ID != "billing" {
			t.Errorf("abandoned change applied: %s", marshal(t, r.View))
		}
	})
	t.Run("a revert that abandons nothing", func(t *testing.T) {
		b := newLog(t)
		b.unfinished(newRes("audit", "audit", nil))
		b.change(draft{Type: event.TypeRevert, Payload: event.RevertPayload{Removed: "eyJ9"}})
		wantProblems(t, b.replay(nil), "incomplete-change@1")
	})
	t.Run("a revert of another change", func(t *testing.T) {
		b := newLog(t)
		cid, _ := b.unfinished(newRes("audit", "audit", nil))
		b.unfinished(newRes("audit2", "audit", nil))
		b.change(revert(cid))
		wantProblems(t, b.replay(nil), "incomplete-change@2,hash-mismatch@3")
	})
	t.Run("a revert with nothing to abandon", func(t *testing.T) {
		b := newLog(t)
		cid := b.change(newRes("billing", "module", nil))
		b.change(revert(cid))
		wantProblems(t, b.replay(nil), "hash-mismatch@3")
	})
	t.Run("a revert with other events", func(t *testing.T) {
		b := newLog(t)
		cid, _ := b.unfinished(newRes("audit", "audit", nil))
		b.change(revert(cid), newRes("billing", "module", nil))
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
}

func TestReplayChangeShape(t *testing.T) {
	applied := event.Outcome{Status: event.Applied}
	t.Run("marker lists other events", func(t *testing.T) {
		b := newLog(t)
		cid, ids := b.unfinished(newRes("a", "module", nil), newRes("b", "module", nil))
		b.commit(cid, []string{ids[1], ids[0]}, applied)
		wantProblems(t, b.replay(nil), "hash-mismatch@3")
	})
	t.Run("change resumes", func(t *testing.T) {
		b := newLog(t)
		cid, ids := b.unfinished(newRes("a", "module", nil))
		b.change(newRes("b", "module", nil))
		b.commit(cid, ids, applied)
		wantProblems(t, b.replay(nil), "hash-mismatch@4")
	})
	t.Run("marker not last", func(t *testing.T) {
		b := newLog(t)
		cid, ids := b.unfinished(newRes("a", "module", nil))
		b.commit(cid, ids, applied)
		b.event(cid, newRes("b", "module", nil))
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
	t.Run("mixed outcomes", func(t *testing.T) {
		b := newLog(t)
		cid, ids := b.unfinished(newRes("a", "module", nil))
		b.commit(cid, ids, event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange})
		wantProblems(t, b.replay(nil), "hash-mismatch@1")
	})
	t.Run("rejected with no cause", func(t *testing.T) {
		b := newLog(t)
		d := newRes("a", "module", nil)
		cr := event.Outcome{Status: event.Rejected, Reason: event.ReasonChangeRejected}
		d.Edit = func(e *event.Event) { e.Outcome = cr }
		cid, ids := b.unfinished(d)
		b.commit(cid, ids, cr)
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
	t.Run("the marker is not its own cause", func(t *testing.T) {
		b := newLog(t)
		d := newRes("a", "module", nil)
		d.Edit = func(e *event.Event) {
			e.Outcome = event.Outcome{Status: event.Rejected, Reason: event.ReasonChangeRejected}
		}
		cid, ids := b.unfinished(d)
		b.commit(cid, ids, event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange, Detail: "x"})
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
	t.Run("marker reason differs", func(t *testing.T) {
		b := newLog(t)
		d := newRes("a", "module", nil)
		d.Edit = func(e *event.Event) {
			e.Outcome = event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange, Detail: "x"}
		}
		cid, ids := b.unfinished(d)
		b.commit(cid, ids, event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange, Detail: "y"})
		wantProblems(t, b.replay(nil), "hash-mismatch@2")

		b = newLog(t)
		cid, ids = b.unfinished(d)
		b.commit(cid, ids, event.Outcome{Status: event.Rejected, Reason: event.ReasonNoRulesInForce, Detail: "x"})
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
	t.Run("another realm", func(t *testing.T) {
		b := newLog(t)
		d := newRes("a", "module", nil)
		d.Edit = func(e *event.Event) { e.Realm = "com.other" }
		b.change(d)
		wantProblems(t, b.replay(nil), "hash-mismatch@1")
	})
	t.Run("rejected changes are checked, not applied", func(t *testing.T) {
		b := newLog(t)
		b.rejected(newRes("a", "module", nil), newRes("b", "module", nil))
		r := b.replay(nil)
		wantProblems(t, r, "")
		if len(r.View.Resources) != 0 || r.View.Log.HeadSeq != 3 {
			t.Errorf("view: %s", marshal(t, r.View))
		}
	})
}

func TestReplayPins(t *testing.T) {
	b := newLog(t)
	b.change(pin("sh.raci", "1.9.0", digestA))
	b.change(pin("sh.raci", "1.10.0", digestB)) // numeric, not textual
	b.change(pin("sh.raci", "1.9.0", digestB))  // downgrade and mismatch
	b.change(pin("sh.raci", "2.0.0", digestA))
	wantProblems(t, b.replay(nil), "pin-mismatch@5,pin-downgrade@5")

	t.Run("imported rule without its pin", func(t *testing.T) {
		b := newLog(t)
		b.change(pin("sh.raci", "1.0.5", digestA))
		b.change(rule(t, "sh.raci:A-001", 0, event.StateP))
		wantProblems(t, b.replay(nil), "hash-mismatch@3")
	})
	t.Run("imported rule before its pin", func(t *testing.T) {
		b := newLog(t)
		b.change(rule(t, "sh.raci:A-001", 0, event.StateP), pin("sh.raci", "1.0.5", digestA))
		wantProblems(t, b.replay(nil), "hash-mismatch@1")
	})
	t.Run("imported rule after another realm's pin", func(t *testing.T) {
		b := newLog(t)
		b.change(pin("dev.other", "1.0.5", digestA), rule(t, "sh.raci:A-001", 0, event.StateP))
		wantProblems(t, b.replay(nil), "hash-mismatch@2")
	})
}

func TestReplayFindings(t *testing.T) {
	b := newLog(t)
	cid, ids := b.unfinished(newRes("a", "module", nil))
	b.commit(cid, ids, event.Outcome{Status: event.Applied}, event.Finding{Code: "no-matching-rule", Detail: "a"})
	d := newRes("b", "module", nil)
	failed := event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange}
	d.Edit = func(e *event.Event) { e.Outcome = failed }
	cid, ids = b.unfinished(d)
	b.commit(cid, ids, failed, event.Finding{Code: "no-matching-rule", Detail: "b"})
	r := b.replay(nil)
	wantProblems(t, r, "")
	if len(r.Findings) != 1 || r.Findings[0].Seq != 2 || r.Findings[0].Finding.Detail != "a" {
		t.Errorf("findings: %+v", r.Findings)
	}
}

func TestReplayUndecodablePayload(t *testing.T) {
	// Events that bypass Parse: replay still never panics.
	e := event.Event{Seq: 1, Realm: realm, ChangeID: "c", Type: event.TypeResource, Payload: []byte(`{`)}
	m := event.Event{Seq: 2, Realm: realm, ChangeID: "c", Type: event.TypeCommit, Payload: []byte(`{`)}
	wantProblems(t, Replay(realm, []event.Event{e, m}, nil), "hash-mismatch@2")
	m.Payload = []byte(`{"events":[""],"reads":{}}`)
	m.Outcome.Status = event.Applied
	e.Outcome.Status = event.Applied
	wantProblems(t, Replay(realm, []event.Event{e, m}, nil), "hash-mismatch@1")
	e.Type = event.TypeRevert
	wantProblems(t, Replay(realm, []event.Event{e, m}, nil), "hash-mismatch@1")
	e.Type, e.Payload = event.TypeConstraint, []byte(`{"constraint":"separation-of-duties","op":"add-pair","params":{}}`)
	wantProblems(t, Replay(realm, []event.Event{e, m}, nil), "hash-mismatch@1")
}

func TestCompareSemver(t *testing.T) {
	for _, c := range []struct {
		a, b string
		sign int
	}{
		{"1.0.0", "1.0.0", 0}, {"1.9.0", "1.10.0", -1}, {"2.0.0", "1.99.99", 1}, {"0.0.10", "0.0.9", 1},
		{"18446744073709551616.0.0", "18446744073709551615.0.0", 1},
	} {
		got := compareSemver(c.a, c.b)
		if (got < 0 && c.sign >= 0) || (got > 0 && c.sign <= 0) || (got == 0 && c.sign != 0) {
			t.Errorf("compare(%s, %s) = %d", c.a, c.b, got)
		}
	}
}

func TestReplayChecksBefore(t *testing.T) {
	billing := own("billing")
	b := newLog(t)
	b.change(newRes("billing", "module", nil))
	// Earlier events of the same change count.
	b.change(
		entry(event.EntryAdd, billing, "deliver", "github:bob", "", "R"),
		entry(event.EntryUpdate, billing, "deliver", "github:bob", "R", "AR"),
	)
	// A rejected change is not checked.
	b.rejected(entry(event.EntryUpdate, billing, "deliver", "github:bob", "C", "A"))
	r := b.replay(nil)
	wantProblems(t, r, "")
	if r.View.Entries[0].Roles != "AR" {
		t.Errorf("roles: %s", marshal(t, r.View))
	}

	b.change(entry(event.EntryUpdate, billing, "deliver", "github:bob", "R", "A"))
	wantProblems(t, b.replay(nil), fmt.Sprintf("hash-mismatch@%d", len(b.Events)-1))

	t.Run("a removal of a delete", func(t *testing.T) {
		b := newLog(t)
		b.change(newRes("billing", "module", nil))
		b.change(entry(event.EntryAdd, billing, "deliver", "github:bob", "", "R"))
		b.change(delRes("billing", "module", nil), entry(event.EntryRemove, billing, "deliver", "github:bob", "A", ""))
		wantProblems(t, b.replay(nil), "hash-mismatch@6")
	})
}

func TestReplayKeepsWhatComesBeforeAnInvalidEvent(t *testing.T) {
	b := newLog(t)
	cid, ids := b.unfinished(newRes("a", "module", nil))
	b.commit(cid, ids, event.Outcome{Status: event.Applied}, event.Finding{Code: "no-matching-rule", Detail: "a"})
	b.change(entry(event.EntryAdd, own("nope"), "deliver", "github:bob", "", "R"))
	b.unfinished(newRes("b", "module", nil))
	b.change(entry(event.EntryUpdate, own("a"), "deliver", "github:bob", "C", "A"))
	// The walk stops at seq 6: the findings of a marker past it are not
	// carried (RACIFILE-033).
	cid, ids = b.unfinished(newRes("c", "module", nil))
	b.commit(cid, ids, event.Outcome{Status: event.Applied}, event.Finding{Code: "no-matching-rule", Detail: "c"})
	r := b.replay(nil)
	wantProblems(t, r, "dangling-reference@3,incomplete-change@5,hash-mismatch@6")
	if len(r.Findings) != 1 || r.Findings[0].Finding.Detail != "a" {
		t.Errorf("findings: %+v", r.Findings)
	}
}
