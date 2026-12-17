// Package logtest builds audit logs of valid events, sealed in a chain, as a
// CLI would write them, for the tests of replay and verification. Only tests
// import it.
package logtest

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/model"
)

// Alice is the actor of every event unless a Draft edits it.
var Alice = event.Actor{Party: "github:alice", Via: event.ViaUser}

// Two distinct digests.
var (
	DigestA = digest.Sum([]byte("a"))
	DigestB = digest.Sum([]byte("b"))
)

// RuleBody is the body of every rule event that Rule makes.
var RuleBody = json.RawMessage(`{"activities":["deliver"],"kind":"activity-set","name":"modules","resource-type":"module"}`)

// Builder writes the log of one realm.
type Builder struct {
	t     testing.TB
	realm model.RealmID
	n     int
	lines [][]byte
	// Events are the events written so far, as parsed back.
	Events []event.Event
}

// New returns a builder of an empty log of realm.
func New(t testing.TB, realm model.RealmID) *Builder { return &Builder{t: t, realm: realm} }

// Draft is an event before its envelope is filled in.
type Draft struct {
	Type    event.Type
	Payload any
	Edit    func(*event.Event)
}

// UUID returns a fresh UUIDv7.
func (b *Builder) UUID() string {
	b.n++
	return fmt.Sprintf("01900000-0000-7000-8000-%012x", b.n)
}

// Add seals e after the log and appends it. It must be a valid event on its
// own, or the test fails.
func (b *Builder) Add(e *event.Event) *event.Event {
	b.t.Helper()
	e.Seq = uint64(len(b.Events) + 1)
	prev := digest.Zero
	if len(b.Events) > 0 {
		prev = b.Events[len(b.Events)-1].Hash
	}
	if err := e.Seal(prev); err != nil {
		b.t.Fatal(err)
	}
	line, err := e.Line()
	if err != nil {
		b.t.Fatal(err)
	}
	parsed, err := event.Parse(line)
	if err != nil {
		b.t.Fatalf("seq %d is not a valid event: %v\n%s", e.Seq, err, line)
	}
	b.lines = append(b.lines, line)
	b.Events = append(b.Events, parsed)
	return &b.Events[len(b.Events)-1]
}

// Event appends one event of change cid, applied, by Alice, then applies
// the draft's edit.
func (b *Builder) Event(cid string, d Draft) *event.Event {
	b.t.Helper()
	e := &event.Event{
		Raci:     event.FormatVersion,
		ID:       b.UUID(),
		TS:       "2026-12-13T10:00:00.000Z",
		Realm:    b.realm,
		Type:     d.Type,
		ChangeID: cid,
		Actor:    Alice,
		Outcome:  event.Outcome{Status: event.Applied},
	}
	if err := e.SetPayload(d.Payload); err != nil {
		b.t.Fatal(err)
	}
	if d.Edit != nil {
		d.Edit(e)
	}
	return b.Add(e)
}

// Commit appends the commit marker of change cid.
func (b *Builder) Commit(cid string, ids []string, outcome event.Outcome, findings ...event.Finding) *event.Event {
	b.t.Helper()
	return b.Event(cid, Draft{event.TypeCommit, event.CommitPayload{Events: ids, Findings: findings}, func(e *event.Event) { e.Outcome = outcome }})
}

// Unfinished appends a change without its commit marker and returns its
// change id and event ids.
func (b *Builder) Unfinished(ds ...Draft) (string, []string) {
	b.t.Helper()
	cid := b.UUID()
	var ids []string
	for _, d := range ds {
		ids = append(ids, b.Event(cid, d).ID)
	}
	return cid, ids
}

// Change appends an applied change and its marker, and returns its id.
func (b *Builder) Change(ds ...Draft) string {
	b.t.Helper()
	cid, ids := b.Unfinished(ds...)
	b.Commit(cid, ids, event.Outcome{Status: event.Applied})
	return cid
}

// Rejected appends a change that its first event rejects with
// invalid-change, and its marker.
func (b *Builder) Rejected(ds ...Draft) string {
	b.t.Helper()
	first := event.Outcome{Status: event.Rejected, Reason: event.ReasonInvalidChange, Detail: "no"}
	other := event.Outcome{Status: event.Rejected, Reason: event.ReasonChangeRejected}
	for i := range ds {
		o, edit := other, ds[i].Edit
		if i == 0 {
			o = first
		}
		ds[i].Edit = func(e *event.Event) {
			e.Outcome = o
			if edit != nil {
				edit(e)
			}
		}
	}
	cid, ids := b.Unfinished(ds...)
	b.Commit(cid, ids, first)
	return cid
}

// Data is the log file.
func (b *Builder) Data() []byte {
	var buf bytes.Buffer
	for _, l := range b.lines {
		buf.Write(l)
		buf.WriteByte('\n')
	}
	return buf.Bytes()
}

// Read is the log as eventlog reads it back. The log must be intact, or the
// test fails.
func (b *Builder) Read() eventlog.Result {
	b.t.Helper()
	res := eventlog.Check(b.Data())
	if !res.Intact() {
		b.t.Fatalf("log not intact: %+v", res.Problems)
	}
	return res
}

// Ref is a reference to a resource of realm.
func Ref(realm model.RealmID, id model.ResourceID) model.ResourceRef {
	return model.ResourceRef{Realm: realm, ID: id}
}

// NewRes creates a resource.
func NewRes(id model.ResourceID, typ string, parent *model.ResourceRef) Draft {
	return Draft{event.TypeResource, event.ResourcePayload{Op: event.ResourceNew, Resource: model.Resource{ID: id, Type: typ, Parent: parent}}, nil}
}

// DelRes deletes a resource, repeating its declaration.
func DelRes(id model.ResourceID, typ string, parent *model.ResourceRef) Draft {
	return Draft{event.TypeResource, event.ResourcePayload{Op: event.ResourceDelete, Resource: model.Resource{ID: id, Type: typ, Parent: parent}}, nil}
}

// Entry changes an entry.
func Entry(op event.EntryOp, ref model.ResourceRef, activity model.ActivityID, party model.PartyID, before, after model.Roles) Draft {
	return Draft{event.TypeEntry, event.EntryPayload{Op: op, Target: event.Target{Activity: activity, Party: party, Resource: ref}, Before: before, After: after}, nil}
}

// Enable enables a constraint.
func Enable(c constraint.Name) Draft {
	return Draft{event.TypeConstraint, event.ConstraintPayload{Constraint: c, Op: event.ConstraintEnable}, nil}
}

// AddPair adds a separation-of-duties pair, given as JSON.
func AddPair(params string) Draft {
	return Draft{event.TypeConstraint, event.ConstraintPayload{Constraint: constraint.SeparationOfDuties, Op: event.ConstraintAddPair, Params: json.RawMessage(params)}, nil}
}

// Rule records a rule with RuleBody. A qualified id is imported.
func Rule(t testing.TB, id string, revision int, state event.RuleState) Draft {
	t.Helper()
	h, err := event.BodyHash(RuleBody)
	if err != nil {
		t.Fatal(err)
	}
	var edit func(*event.Event)
	if strings.Contains(id, ":") {
		edit = func(e *event.Event) { e.Actor.Via = event.ViaImport }
	}
	return Draft{event.TypeRule, event.RulePayload{RuleID: id, Revision: revision, State: state, Format: event.FormatRaci1, Body: RuleBody, BodyHash: h}, edit}
}

// Pin pins a dependency realm.
func Pin(dep model.RealmID, version string, d digest.Digest) Draft {
	return Draft{event.TypePin, event.PinPayload{Op: event.PinSet, DependencyRealm: dep, Version: version, Digest: d},
		func(e *event.Event) { e.Actor.Via = event.ViaImport }}
}

// Revert abandons an unfinished change.
func Revert(abandoned string) Draft {
	return Draft{event.TypeRevert, event.RevertPayload{Abandoned: abandoned}, nil}
}
