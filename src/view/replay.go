package view

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/model"
)

// Code is a finding code that replay produces (SPEC.md section 7.1).
type Code string

// The problems that only replay finds. Each makes the log unreplayable
// (SPEC.md section 4.1).
const (
	// HashMismatch: an event that is valid on its own is not valid where it
	// stands in the log, e.g. an imported rule without its pin.
	HashMismatch      Code = "hash-mismatch"
	IncompleteChange  Code = "incomplete-change"
	PinMismatch       Code = "pin-mismatch"
	PinDowngrade      Code = "pin-downgrade"
	DanglingReference Code = "dangling-reference"
)

// Problem is one problem that replay found, at the seq of the event it
// concerns.
type Problem struct {
	Code   Code
	Seq    uint64
	Detail string
}

// Recorded is a finding that the commit marker at Seq recorded.
type Recorded struct {
	Seq     uint64
	Finding event.Finding
}

// Result is the outcome of a replay.
type Result struct {
	// View is the state that the applied changes give. It is the view of
	// the log only when Replayable.
	View View
	// Problems lists what makes the log unreplayable, in log order. Replay
	// stops at a hash-mismatch.
	Problems []Problem
	// Findings are those of the applied commit markers, in log order. Those
	// of a rejected marker describe a state that never applied
	// (RACIFILE-057).
	Findings []Recorded
}

// Replayable reports whether replay found no problem.
func (r Result) Replayable() bool { return len(r.Problems) == 0 }

// Lookup reports whether a resource of another realm is live in an ancestor
// of the replayed realm. Replay of one log knows only its own realm's
// resources, so a nil Lookup makes every reference to another realm a
// dangling-reference: an unknown is never read as live (SPEC.md section 1.1).
type Lookup func(model.ResourceRef) bool

// Replay rebuilds the view of realm from the events of its log, in order:
// every line of the log as read, so none past a hash-mismatch and of no
// other format version (eventlog.Result.Events of such a log). It applies a
// change only when its commit marker is present and applied (SPEC.md section
// 4.1) and reports, besides the view:
//
//   - incomplete-change for a change with no commit marker that the applied
//     revert right after it does not abandon;
//   - pin-mismatch and pin-downgrade among applied pins (section 6.2);
//   - dangling-reference for an entry target or a parent that is not a live
//     resource of realm or, through ancestors, of an ancestor (section 1.1);
//   - hash-mismatch, where replay stops, for an event that is not valid
//     where it stands: an envelope realm other than realm, a change that
//     resumes after another one, a commit marker that is not last, does not
//     list its change's events, or disagrees with their outcomes, a revert
//     that abandons anything but the unfinished change right before it, a
//     reused resource id, a delete that is not first, does not name a live
//     resource as declared, or lacks exactly its removals, an entry event
//     whose before is not the roles that realm records on its target, and
//     an imported rule that does not follow a pin of its realm in its change
//     (SPEC.md sections 1.1, 1.2, 4.1 and 6.2, RACIAUD-110 to 116).
func Replay(realm model.RealmID, events []event.Event, ancestors Lookup) Result {
	r := &replayer{
		realm:     realm,
		ancestors: ancestors,
		live:      map[model.ResourceID]model.Resource{},
		created:   map[model.ResourceID]bool{},
		entries:   map[entryKey]model.Roles{},
		enabled:   map[constraint.Name]bool{},
		pairs:     map[string]json.RawMessage{},
		pins:      Pins{},
		history:   map[model.RealmID][]Pin{},
		rules:     map[string]RuleInForce{},
	}
	r.closed = closedChanges(events)
	if err := r.run(events); err != nil {
		// Findings before the invalid event stay, and so does an
		// unfinished change right before it (raci-spec ucu.31).
		if r.unfinished != nil {
			r.incomplete(r.unfinished)
		}
		var bad *invalidEvent
		if !errors.As(err, &bad) {
			bad = &invalidEvent{detail: err.Error()}
		}
		r.problem(HashMismatch, bad.seq, "%s", bad.detail)
	}
	r.res.View = r.view(events)
	return r.res
}

type entryKey struct {
	realm    model.RealmID
	id       model.ResourceID
	activity model.ActivityID
	party    model.PartyID
}

type replayer struct {
	realm     model.RealmID
	ancestors Lookup
	live      map[model.ResourceID]model.Resource
	created   map[model.ResourceID]bool
	entries   map[entryKey]model.Roles
	enabled   map[constraint.Name]bool
	pairs     map[string]json.RawMessage
	pins      Pins
	history   map[model.RealmID][]Pin
	rules     map[string]RuleInForce
	res       Result
	// unfinished is the first event of an unfinished change right before
	// the change being walked.
	unfinished *event.Event
	// closed holds the changes that have a commit marker or a revert that
	// abandons them anywhere in the log.
	closed map[string]bool
}

// closedChanges scans the whole log for the changes that are not
// incomplete: those with a commit marker, and those that a revert abandons
// (SPEC.md section 7.1). A change cut off where replay stops is incomplete
// only if it is not closed.
func closedChanges(events []event.Event) map[string]bool {
	closed := map[string]bool{}
	for k := range events {
		e := &events[k]
		switch e.Type {
		case event.TypeCommit:
			closed[e.ChangeID] = true
		case event.TypeRevert:
			if p, err := e.DecodePayload(); err == nil && p.(event.RevertPayload).Abandoned != "" {
				closed[p.(event.RevertPayload).Abandoned] = true
			}
		}
	}
	return closed
}

// invalidEvent is an event that is not valid where it stands (hash-mismatch).
type invalidEvent struct {
	seq    uint64
	detail string
}

func (e *invalidEvent) Error() string { return fmt.Sprintf("seq %d: %s", e.seq, e.detail) }

func invalid(e *event.Event, format string, args ...any) error {
	return &invalidEvent{seq: e.Seq, detail: fmt.Sprintf(format, args...)}
}

func (r *replayer) problem(code Code, seq uint64, format string, args ...any) {
	r.res.Problems = append(r.res.Problems, Problem{Code: code, Seq: seq, Detail: fmt.Sprintf(format, args...)})
}

func (r *replayer) incomplete(first *event.Event) {
	if r.closed[first.ChangeID] {
		return
	}
	r.problem(IncompleteChange, first.Seq, "change %s has neither a commit marker nor an applied revert that abandons it", first.ChangeID)
}

// run walks the log change by change.
func (r *replayer) run(events []event.Event) error {
	seen := map[string]bool{}
	for i := 0; i < len(events); {
		first := &events[i]
		if seen[first.ChangeID] {
			return invalid(first, "change %s resumes after another change", first.ChangeID)
		}
		seen[first.ChangeID] = true
		j := i + 1
		for j < len(events) && events[j].ChangeID == first.ChangeID {
			j++
		}
		change := events[i:j]
		i = j
		for k := range change {
			e := &change[k]
			if e.Realm != r.realm {
				return invalid(e, "realm %s in the log of %s", e.Realm, r.realm)
			}
			if e.Type == event.TypeCommit && k != len(change)-1 {
				return invalid(e, "a commit marker is not the last event of its change")
			}
		}
		marker := &change[len(change)-1]
		if marker.Type != event.TypeCommit {
			if r.unfinished != nil {
				r.incomplete(r.unfinished)
			}
			r.unfinished = first
			continue
		}
		body := change[:len(change)-1]
		p, err := r.checkChange(marker, body)
		if err != nil {
			return err
		}
		abandoned, err := abandons(body)
		if err != nil {
			return err
		}
		if abandoned != "" && (r.unfinished == nil || abandoned != r.unfinished.ChangeID) {
			return invalid(first, "the revert abandons %s, which is not the r.unfinished change right before it", abandoned)
		}
		if r.unfinished != nil && abandoned == "" {
			r.incomplete(r.unfinished)
		}
		r.unfinished = nil
		if marker.Outcome.Status != event.Applied {
			continue
		}
		if err := r.apply(body); err != nil {
			return err
		}
		for _, f := range p.Findings {
			r.res.Findings = append(r.res.Findings, Recorded{Seq: marker.Seq, Finding: f})
		}
	}
	if r.unfinished != nil {
		r.incomplete(r.unfinished)
		r.unfinished = nil
	}
	return nil
}

// checkChange checks a commit marker against the events of its change: it
// lists their ids in log order, and every one has its status. A rejected
// change has an event that caused the rejection, and the marker carries the
// reason and detail of the first one (SPEC.md section 4.1).
func (r *replayer) checkChange(marker *event.Event, body []event.Event) (event.CommitPayload, error) {
	decoded, err := marker.DecodePayload()
	if err != nil {
		return event.CommitPayload{}, invalid(marker, "%v", err)
	}
	p := decoded.(event.CommitPayload)
	ids := make([]string, len(body))
	for k := range body {
		ids[k] = body[k].ID
	}
	if !slices.Equal(p.Events, ids) {
		return p, invalid(marker, "the commit marker does not list the events of its change in log order")
	}
	status := marker.Outcome.Status
	var cause *event.Event
	for k := range body {
		e := &body[k]
		if e.Outcome.Status != status {
			return p, invalid(e, "outcome %s in a change whose commit marker is %s", e.Outcome.Status, status)
		}
		if cause == nil && status == event.Rejected && e.Outcome.Reason != event.ReasonChangeRejected {
			cause = e
		}
	}
	if status == event.Rejected {
		if cause == nil {
			return p, invalid(marker, "no event of the rejected change caused the rejection")
		}
		if marker.Outcome.Reason != cause.Outcome.Reason || marker.Outcome.Detail != cause.Outcome.Detail {
			return p, invalid(marker, "the commit marker does not carry the reason and detail of seq %d", cause.Seq)
		}
	}
	return p, nil
}

// abandons returns the change that a revert change abandons, if any. A
// revert is a change of its own.
func abandons(body []event.Event) (string, error) {
	for k := range body {
		e := &body[k]
		if e.Type != event.TypeRevert {
			continue
		}
		if len(body) != 1 {
			return "", invalid(e, "a revert is a change of its own")
		}
		p, err := e.DecodePayload()
		if err != nil {
			return "", invalid(e, "%v", err)
		}
		return p.(event.RevertPayload).Abandoned, nil
	}
	return "", nil
}

// apply applies the events of an applied change, in order.
func (r *replayer) apply(body []event.Event) error {
	pinned := map[model.RealmID]bool{}
	for k := 0; k < len(body); k++ {
		e := &body[k]
		decoded, err := e.DecodePayload()
		if err != nil {
			return invalid(e, "%v", err)
		}
		switch p := decoded.(type) {
		case event.ResourcePayload:
			if p.Op == event.ResourceNew {
				err = r.create(e, p.Resource)
				break
			}
			if k != 0 {
				return invalid(e, "a delete is not the first event of its change")
			}
			var n int
			n, err = r.delete(e, p.Resource, body[1:])
			k += n
		case event.EntryPayload:
			err = r.setEntry(e, p)
		case event.ConstraintPayload:
			err = r.constrain(e, p)
		case event.RulePayload:
			err = r.rule(e, p, pinned)
		case event.PinPayload:
			r.pin(e, p)
			pinned[p.DependencyRealm] = true
		}
		// A revert changes no RACI state.
		if err != nil {
			return err
		}
	}
	return nil
}

// isLive reports whether ref names a live resource of the realm or, through
// the lookup, of an ancestor.
func (r *replayer) isLive(ref model.ResourceRef) bool {
	if ref.Realm == r.realm {
		_, ok := r.live[ref.ID]
		return ok
	}
	return r.ancestors != nil && r.ancestors(ref)
}

func (r *replayer) checkLive(e *event.Event, ref model.ResourceRef, what string) {
	if !r.isLive(ref) {
		r.problem(DanglingReference, e.Seq, "%s %s/%s is not a live resource of %s or an ancestor", what, ref.Realm, ref.ID, r.realm)
	}
}

func (r *replayer) create(e *event.Event, res model.Resource) error {
	if r.created[res.ID] {
		return invalid(e, "resource %q was created before: ids are never reused", res.ID)
	}
	if res.Parent != nil {
		r.checkLive(e, *res.Parent, "parent")
	}
	r.created[res.ID] = true
	r.live[res.ID] = res
	return nil
}

// delete applies a delete and the removals that follow it in rest, and
// returns how many events of rest it consumed (SPEC.md section 1.2).
func (r *replayer) delete(e *event.Event, res model.Resource, rest []event.Event) (int, error) {
	declared, ok := r.live[res.ID]
	if !ok {
		return 0, invalid(e, "delete of %q, which is not a live resource", res.ID)
	}
	if declared.Type != res.Type || !sameParent(declared.Parent, res.Parent) {
		return 0, invalid(e, "the delete of %q does not repeat its declaration", res.ID)
	}
	var keys []entryKey
	for k := range r.entries {
		if k.realm == r.realm && k.id == res.ID {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b entryKey) int {
		if c := strings.Compare(string(a.activity), string(b.activity)); c != 0 {
			return c
		}
		return strings.Compare(string(a.party), string(b.party))
	})
	ref := model.ResourceRef{Realm: r.realm, ID: res.ID}
	for n, key := range keys {
		if n >= len(rest) {
			return 0, invalid(e, "the delete of %q lacks the removal of (%s, %s)", res.ID, key.activity, key.party)
		}
		rm := &rest[n]
		if !r.isRemoval(rm, e, ref) {
			return 0, invalid(rm, "expected the removal of (%s, %s) on the deleted %q", key.activity, key.party, res.ID)
		}
		p, _ := rm.DecodePayload()
		if t := p.(event.EntryPayload).Target; t.Activity != key.activity || t.Party != key.party {
			return 0, invalid(rm, "expected the removal of (%s, %s) on the deleted %q", key.activity, key.party, res.ID)
		}
		if before := p.(event.EntryPayload).Before; before != r.entries[key] {
			return 0, invalid(rm, "before %q, but the realm records %q", before, r.entries[key])
		}
		delete(r.entries, key)
	}
	if n := len(keys); n < len(rest) && r.isRemoval(&rest[n], e, ref) {
		return 0, invalid(&rest[n], "a removal of the deleted %q beyond its entries", res.ID)
	}
	delete(r.live, res.ID)
	var orphans []model.ResourceID
	for _, child := range r.live {
		if child.Parent != nil && *child.Parent == ref {
			orphans = append(orphans, child.ID)
		}
	}
	slices.Sort(orphans)
	for _, id := range orphans {
		r.problem(DanglingReference, e.Seq, "resource %q has the deleted %q as its parent", id, res.ID)
	}
	return len(keys), nil
}

// isRemoval reports whether e is a removal by the actor of del, with no
// cause, of an entry on ref.
func (r *replayer) isRemoval(e, del *event.Event, ref model.ResourceRef) bool {
	if e.Type != event.TypeEntry || e.Actor != del.Actor || e.Cause != nil {
		return false
	}
	p, err := e.DecodePayload()
	if err != nil {
		return false
	}
	ep := p.(event.EntryPayload)
	return ep.Op == event.EntryRemove && ep.Target.Resource == ref
}

func sameParent(a, b *model.ResourceRef) bool {
	if a == nil || b == nil {
		return a == b
	}
	return *a == *b
}

// setEntry sets the roles of an entry to its after. Its before must be the
// roles that the realm records on the target (RACIAUD-116).
func (r *replayer) setEntry(e *event.Event, p event.EntryPayload) error {
	t := p.Target
	key := entryKey{realm: t.Resource.Realm, id: t.Resource.ID, activity: t.Activity, party: t.Party}
	if p.Before != r.entries[key] {
		return invalid(e, "before %q, but the realm records %q", p.Before, r.entries[key])
	}
	r.checkLive(e, t.Resource, "target")
	if p.After == "" {
		delete(r.entries, key)
		return nil
	}
	r.entries[key] = p.After
	return nil
}

func (r *replayer) constrain(e *event.Event, p event.ConstraintPayload) error {
	if p.Op == event.ConstraintEnable {
		r.enabled[p.Constraint] = true
		return nil
	}
	pair, err := NormalizePair(p.Params)
	if err != nil {
		return invalid(e, "%v", err)
	}
	r.pairs[string(pair)] = pair
	return nil
}

// rule records a rule's state. A rule is in force when its latest applied
// event has state P or I and no later pin of its realm took it out
// (SPEC.md sections 3 and 6.2). supersedes has no implicit effect.
func (r *replayer) rule(e *event.Event, p event.RulePayload, pinned map[model.RealmID]bool) error {
	if dep, _, ok := strings.Cut(p.RuleID, ":"); ok && !pinned[model.RealmID(dep)] {
		return invalid(e, "imported rule %s does not follow a pin of %s in its change", p.RuleID, dep)
	}
	if p.State == event.StateP || p.State == event.StateI {
		r.rules[p.RuleID] = RuleInForce{BodyHash: p.BodyHash, Revision: p.Revision, RuleID: p.RuleID}
		return nil
	}
	delete(r.rules, p.RuleID)
	return nil
}

// pin sets a dependency realm's pin and takes its imported rules out of
// force: the rule events after it in its change are the whole imported set.
func (r *replayer) pin(e *event.Event, p event.PinPayload) {
	dep := p.DependencyRealm
	for _, h := range r.history[dep] {
		if h.Version == p.Version && h.Digest != p.Digest {
			r.problem(PinMismatch, e.Seq, "%s %s pinned with digest %s, earlier with %s", dep, p.Version, p.Digest, h.Digest)
			break
		}
	}
	for _, h := range r.history[dep] {
		if compareSemver(p.Version, h.Version) < 0 {
			r.problem(PinDowngrade, e.Seq, "%s pinned at %s after %s", dep, p.Version, h.Version)
			break
		}
	}
	pin := Pin{Digest: p.Digest, Version: p.Version}
	r.history[dep] = append(r.history[dep], pin)
	r.pins[dep] = pin
	prefix := string(dep) + ":"
	for id := range r.rules {
		if strings.HasPrefix(id, prefix) {
			delete(r.rules, id)
		}
	}
}

// compareSemver compares two MAJOR.MINOR.PATCH versions without leading
// zeros, as event.Parse admits them, numerically and without overflow.
func compareSemver(a, b string) int {
	as, bs := strings.Split(a, "."), strings.Split(b, ".")
	for i := range as {
		x, y := as[i], bs[i]
		if len(x) != len(y) {
			return len(x) - len(y)
		}
		if c := strings.Compare(x, y); c != 0 {
			return c
		}
	}
	return 0
}

// view returns the state as a normalized view.
func (r *replayer) view(events []event.Event) View {
	v := Empty(r.realm)
	if n := len(events); n > 0 {
		v.Log = LogHead{HeadHash: events[n-1].Hash, HeadSeq: events[n-1].Seq}
	}
	for _, res := range r.live {
		v.Resources = append(v.Resources, res)
	}
	for k, roles := range r.entries {
		v.Entries = append(v.Entries, model.Entry{
			Activity: k.activity,
			Party:    k.party,
			Resource: model.ResourceRef{Realm: k.realm, ID: k.id},
			Roles:    roles,
		})
	}
	for c := range r.enabled {
		v.Constraints.Enabled = append(v.Constraints.Enabled, c)
	}
	if len(r.pairs) > 0 {
		v.Constraints.Enabled = append(v.Constraints.Enabled, constraint.SeparationOfDuties)
	}
	for _, p := range r.pairs {
		v.Constraints.Pairs = append(v.Constraints.Pairs, p)
	}
	for dep, p := range r.pins {
		v.Pins[dep] = p
	}
	for _, rule := range r.rules {
		v.RulesInForce = append(v.RulesInForce, rule)
	}
	// The pairs are normalized already, so Normalize cannot fail.
	_ = v.Normalize()
	return v
}
