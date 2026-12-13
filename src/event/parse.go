package event

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/model"
)

// Header holds the members that every event format version keeps (SPEC.md
// section 4.1), so the chain of any log can be checked.
type Header struct {
	Raci     string
	Seq      uint64
	PrevHash digest.Digest
	Hash     digest.Digest
}

var (
	versionPattern = regexp.MustCompile(`^[1-9][0-9]*$`)
	uuid7Pattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
	tsPattern      = regexp.MustCompile(`^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{3}Z$`)
	ruleIDPattern  = regexp.MustCompile(`^([a-z][a-z0-9]*(\.[a-z][a-z0-9]*)*:)?[A-Z0-9]+-[0-9]{3}$`)
	semverPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	base64Pattern  = regexp.MustCompile(`^([A-Za-z0-9+/]{4})*([A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$`)
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// ParseHeader reads the version-independent members of an event line. The
// line must be canonical JSON (which also rules out repeated members), raci a
// positive decimal integer string without leading zeros, seq a positive
// integer, and prev_hash and hash digests. Anything else is ErrInvalid.
func ParseHeader(line []byte) (Header, error) {
	h, _, err := parseHeader(line)
	return h, err
}

func parseHeader(line []byte) (Header, map[string]json.RawMessage, error) {
	c, err := canonical.Transform(line)
	if err != nil {
		return Header{}, nil, invalid("%v", err)
	}
	if !bytes.Equal(c, line) {
		return Header{}, nil, invalid("not in canonical JSON form")
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		return Header{}, nil, invalid("not a JSON object")
	}
	var h Header
	if err := json.Unmarshal(m["raci"], &h.Raci); err != nil || !versionPattern.MatchString(h.Raci) {
		return Header{}, nil, invalid("raci must be a positive decimal integer string")
	}
	if err := json.Unmarshal(m["seq"], &h.Seq); err != nil || h.Seq < 1 {
		return Header{}, nil, invalid("seq must be a positive integer")
	}
	for _, f := range []struct {
		name string
		dst  *digest.Digest
	}{{"prev_hash", &h.PrevHash}, {"hash", &h.Hash}} {
		var s string
		if err := json.Unmarshal(m[f.name], &s); err != nil {
			return Header{}, nil, invalid("%s must be a digest", f.name)
		}
		d, err := digest.Parse(s)
		if err != nil {
			return Header{}, nil, invalid("%s: %v", f.name, err)
		}
		*f.dst = d
	}
	return h, m, nil
}

// Parse reads one log line as a version 1 event. It returns an error wrapping
// ErrUnsupportedVersion for another format version, and ErrInvalid for a line
// that is not a valid version 1 event: not canonical JSON, a repeated or
// unknown member, a missing required member, or a value the schema and the
// spec rule out. Parse does not check the hash against the line or the chain;
// HashLine and package eventlog do.
func Parse(line []byte) (Event, error) {
	h, _, err := parseHeader(line)
	if err != nil {
		return Event{}, err
	}
	if h.Raci != FormatVersion {
		return Event{}, fmt.Errorf("%w: %q", ErrUnsupportedVersion, h.Raci)
	}
	var e Event
	if err := strictDecode(line, &e); err != nil {
		return Event{}, err
	}
	// The line is canonical, so a valid event re-marshals to the same bytes.
	// A missing required member, a null or an empty optional value does not.
	back, err := e.Line()
	if err != nil || !bytes.Equal(back, line) {
		return Event{}, invalid("a member is missing, null or empty")
	}
	if err := e.Validate(); err != nil {
		return Event{}, err
	}
	return e, nil
}

func strictDecode(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return invalid("%v", err)
	}
	return nil
}

// DecodePayload returns the typed payload of the event (EntryPayload,
// ResourcePayload, ConstraintPayload, RulePayload, PinPayload, RevertPayload
// or CommitPayload). Unknown members are ErrInvalid.
func (e *Event) DecodePayload() (any, error) {
	var p any
	switch e.Type {
	case TypeEntry:
		p = &EntryPayload{}
	case TypeResource:
		p = &ResourcePayload{}
	case TypeConstraint:
		p = &ConstraintPayload{}
	case TypeRule:
		p = &RulePayload{}
	case TypePin:
		p = &PinPayload{}
	case TypeRevert:
		p = &RevertPayload{}
	case TypeCommit:
		p = &CommitPayload{}
	default:
		return nil, invalid("unknown type %q", e.Type)
	}
	if err := strictDecode(e.Payload, p); err != nil {
		return nil, err
	}
	// Dereference, so callers switch on value types.
	switch v := p.(type) {
	case *EntryPayload:
		return *v, nil
	case *ResourcePayload:
		return *v, nil
	case *ConstraintPayload:
		return *v, nil
	case *RulePayload:
		return *v, nil
	case *PinPayload:
		return *v, nil
	case *RevertPayload:
		return *v, nil
	default:
		return *p.(*CommitPayload), nil
	}
}

// Validate checks the event against format version 1 (SPEC.md section 4.1,
// raci-event-1): the envelope, the payload of its type, and the rules that
// link them. It does not check the hash.
func (e *Event) Validate() error {
	if err := e.validateEnvelope(); err != nil {
		return err
	}
	p, err := e.DecodePayload()
	if err != nil {
		return err
	}
	// Payload members that are missing, null or empty do not survive a round
	// trip through the typed payload.
	back, err := canonical.Marshal(p)
	if err != nil {
		return invalid("payload: %v", err)
	}
	if c, err := canonical.Transform(e.Payload); err != nil || !bytes.Equal(back, c) {
		return invalid("payload: a member is missing, null or empty")
	}
	switch v := p.(type) {
	case EntryPayload:
		return v.validate()
	case ResourcePayload:
		return v.validate()
	case ConstraintPayload:
		return v.validate()
	case RulePayload:
		return e.validateRule(v)
	case PinPayload:
		return v.validate()
	case RevertPayload:
		return e.validateRevert(v)
	default:
		return e.validateCommit(p.(CommitPayload))
	}
}

func validTimestamp(s string) bool {
	if !tsPattern.MatchString(s) {
		return false
	}
	_, err := time.Parse(time.RFC3339, s)
	return err == nil
}

func (e *Event) validateEnvelope() error {
	switch {
	case e.Raci != FormatVersion:
		return invalid("raci %q", e.Raci)
	case !uuid7Pattern.MatchString(e.ID):
		return invalid("id %q is not a lowercase UUIDv7", e.ID)
	case e.Seq < 1:
		return invalid("seq %d", e.Seq)
	case !validTimestamp(e.TS):
		return invalid("ts %q", e.TS)
	case !model.ValidRealmID(e.Realm):
		return invalid("realm %q", e.Realm)
	case !uuid7Pattern.MatchString(e.ChangeID):
		return invalid("change_id %q is not a lowercase UUIDv7", e.ChangeID)
	case !model.ValidOpaqueID(string(e.Actor.Party)):
		return invalid("actor.party %q", e.Actor.Party)
	}
	switch e.Actor.Via {
	case ViaUser, ViaAgent, ViaImport, ViaInference:
	default:
		return invalid("actor.via %q", e.Actor.Via)
	}
	if (e.Cause != nil) != (e.Actor.Via == ViaInference) {
		return invalid("cause is present exactly when actor.via is inference")
	}
	if e.Cause != nil && (!ruleIDPattern.MatchString(e.Cause.RuleID) || !uuid7Pattern.MatchString(e.Cause.EventID)) {
		return invalid("cause %+v", *e.Cause)
	}
	if err := e.validateOutcome(); err != nil {
		return err
	}
	for name, r := range e.Constraints {
		if !constraint.Known(name) {
			return invalid("unknown constraint %q", name)
		}
		if r != Pass && r != Fail {
			return invalid("constraint %s: result %q", name, r)
		}
		if r == Fail && e.Outcome.Status == Applied {
			return invalid("an applied event has no failed constraint")
		}
	}
	if !e.PrevHash.Valid() {
		return invalid("prev_hash %q", e.PrevHash)
	}
	if (e.Seq == 1) != (e.PrevHash == digest.Zero) {
		return invalid("prev_hash is the zero digest exactly at seq 1")
	}
	return nil
}

func (e *Event) validateOutcome() error {
	o := e.Outcome
	switch o.Status {
	case Applied:
		if o.Reason != "" || o.Detail != "" {
			return invalid("an applied outcome has no reason or detail")
		}
	case Rejected:
		switch o.Reason {
		case ReasonConstraintViolation, ReasonNoRulesInForce, ReasonInvalidChange, ReasonChangeRejected:
		default:
			return invalid("outcome.reason %q", o.Reason)
		}
	default:
		return invalid("outcome.status %q", o.Status)
	}
	return nil
}

func validRoles(rs model.Roles) bool {
	p, err := model.ParseRoles(string(rs))
	return err == nil && p == rs
}

func (p EntryPayload) validate() error {
	switch p.Op {
	case EntryAdd, EntryUpdate, EntryRemove, EntryReplace:
	default:
		return invalid("entry op %q", p.Op)
	}
	t := p.Target
	if !model.ValidName(string(t.Activity)) || !model.ValidOpaqueID(string(t.Party)) || !t.Resource.Valid() {
		return invalid("entry target %+v", t)
	}
	if !validRoles(p.Before) || !validRoles(p.After) {
		return invalid("entry roles %q -> %q are not in the order A, R, C, I", p.Before, p.After)
	}
	if p.Op == EntryRemove && p.After != "" {
		return invalid("a remove has after \"\"")
	}
	if c := p.Conflict; c != nil && (!ruleIDPattern.MatchString(c.Kept) || !ruleIDPattern.MatchString(c.Dropped)) {
		return invalid("entry conflict %+v", *c)
	}
	return nil
}

func (p ResourcePayload) validate() error {
	if p.Op != ResourceNew && p.Op != ResourceDelete {
		return invalid("resource op %q", p.Op)
	}
	r := p.Resource
	if !model.ValidOpaqueID(string(r.ID)) || !model.ValidName(r.Type) {
		return invalid("resource %q of type %q", r.ID, r.Type)
	}
	if r.Parent != nil && !r.Parent.Valid() {
		return invalid("resource parent %+v", *r.Parent)
	}
	return nil
}

func (p ConstraintPayload) validate() error {
	switch p.Op {
	case ConstraintEnable:
		if !constraint.Known(p.Constraint) || p.Constraint == constraint.SeparationOfDuties {
			return invalid("enable %q: separation-of-duties is switched on by add-pair", p.Constraint)
		}
		if p.Params != nil {
			return invalid("enable takes no params")
		}
	case ConstraintAddPair:
		if p.Constraint != constraint.SeparationOfDuties {
			return invalid("add-pair is valid only for separation-of-duties")
		}
		if !isObject(p.Params) {
			return invalid("add-pair params must be a conflict pair object")
		}
	default:
		return invalid("constraint op %q", p.Op)
	}
	return nil
}

func isObject(raw json.RawMessage) bool {
	var m map[string]json.RawMessage
	return len(raw) > 0 && raw[0] == '{' && json.Unmarshal(raw, &m) == nil
}

func validState(s RuleState) bool {
	return slices.Contains([]RuleState{StateD, StateA, StateP, StateI, StateR, StateT}, s)
}

func (e *Event) validateRule(p RulePayload) error {
	switch {
	case !ruleIDPattern.MatchString(p.RuleID):
		return invalid("rule_id %q", p.RuleID)
	case p.Revision < 0:
		return invalid("revision %d", p.Revision)
	case !validState(p.State):
		return invalid("state %q", p.State)
	case p.Supersedes != "" && !ruleIDPattern.MatchString(p.Supersedes):
		return invalid("supersedes %q", p.Supersedes)
	case p.Format != FormatRaci1:
		return invalid("format %q", p.Format)
	case !isObject(p.Body):
		return invalid("body must be an object")
	}
	if t := p.Transition; t != nil && (!validState(t.From) || t.To != p.State) {
		return invalid("transition %+v must end in state %s", *t, p.State)
	}
	if h, err := BodyHash(p.Body); err != nil || h != p.BodyHash {
		return invalid("body_hash does not match body")
	}
	if e.Actor.Via == ViaImport && (p.Transition != nil || (p.State != StateP && p.State != StateI)) {
		return invalid("an imported rule is in state P or I, with no transition")
	}
	if strings.Contains(p.RuleID, ":") {
		if e.Actor.Via != ViaImport {
			return invalid("a qualified rule id is only imported")
		}
		if err := checkImportedBody(p.Body); err != nil {
			return err
		}
	}
	return nil
}

// checkImportedBody refuses a selector, or a pair side that names one
// resource, in a rule imported from a dependency realm (SPEC.md section 6.2).
func checkImportedBody(body json.RawMessage) error {
	var b struct {
		Selector json.RawMessage `json:"selector"`
		Pair     *struct {
			A, B struct {
				Resource map[string]json.RawMessage `json:"resource"`
			}
		} `json:"pair"`
	}
	if err := json.Unmarshal(body, &b); err != nil {
		return invalid("body: %v", err)
	}
	if b.Selector != nil {
		return invalid("an imported rule has no selector")
	}
	if b.Pair != nil {
		if _, ok := b.Pair.A.Resource["id"]; ok {
			return invalid("an imported pair side names no resource")
		}
		if _, ok := b.Pair.B.Resource["id"]; ok {
			return invalid("an imported pair side names no resource")
		}
	}
	return nil
}

func (p PinPayload) validate() error {
	switch {
	case p.Op != PinSet:
		return invalid("pin op %q", p.Op)
	case !model.ValidRealmID(p.DependencyRealm):
		return invalid("dependency_realm %q", p.DependencyRealm)
	case !semverPattern.MatchString(p.Version):
		return invalid("version %q is not MAJOR.MINOR.PATCH", p.Version)
	case !p.Digest.Valid():
		return invalid("digest %q", p.Digest)
	}
	return nil
}

func (e *Event) validateRevert(p RevertPayload) error {
	switch {
	case p.Removed == "" && p.Abandoned == "":
		return invalid("a revert removes or abandons something")
	case p.Removed != "" && (len(p.Removed) < 4 || !base64Pattern.MatchString(p.Removed)):
		return invalid("removed is not padded base64")
	case p.Abandoned != "" && !uuid7Pattern.MatchString(p.Abandoned):
		return invalid("abandoned %q", p.Abandoned)
	case e.Actor.Via != ViaUser && e.Actor.Via != ViaAgent:
		return invalid("a revert comes from a user or an agent")
	case e.Outcome.Status != Applied:
		return invalid("a revert is applied")
	case len(e.Constraints) != 0:
		return invalid("a revert evaluates no constraint")
	}
	return nil
}

func (e *Event) validateCommit(p CommitPayload) error {
	if len(p.Events) == 0 {
		return invalid("a commit names at least one event")
	}
	seen := map[string]bool{}
	for _, id := range p.Events {
		if !uuid7Pattern.MatchString(id) || seen[id] {
			return invalid("commit event id %q", id)
		}
		seen[id] = true
	}
	for realm, h := range p.Reads {
		switch {
		case !model.ValidRealmID(realm):
			return invalid("reads realm %q", realm)
		case realm == e.Realm:
			return invalid("reads never names the log's own realm")
		case !h.Hash.Valid() || (h.Seq == 0) != (h.Hash == digest.Zero):
			return invalid("reads %s: head %+v", realm, h)
		}
	}
	for _, f := range p.Findings {
		if f.Code != "no-matching-rule" {
			return invalid("commit finding code %q", f.Code)
		}
	}
	return nil
}
