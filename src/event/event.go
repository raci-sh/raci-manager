// Package event defines the append-only audit events of SPEC.md section 4.1,
// format version 1 (schemas/raci-event-1 in raci-spec): a common envelope, a
// type discriminator and one payload object per type.
//
// An event's identity is its line: one RFC 8785 canonical JSON object. Its
// hash is blake3 over that line with the hash member removed (HashLine), and
// Parse accepts only a line that is exactly the canonical form of a valid
// version 1 event.
package event

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/model"
)

// FormatVersion is the value of the raci member of a version 1 event.
const FormatVersion = "1"

// FormatRaci1 is the payload format of a rule body in event version 1.
const FormatRaci1 = "raci/1"

// ErrInvalid marks a line that is not a valid event (hash-mismatch, SPEC.md
// section 7.1).
var ErrInvalid = errors.New("not a valid event")

// ErrUnsupportedVersion marks an event whose format version this package does
// not support (unsupported-version, SPEC.md section 7.1).
var ErrUnsupportedVersion = errors.New("unsupported event format version")

// Type selects the payload of an event.
type Type string

// The event types.
const (
	TypeEntry      Type = "entry"
	TypeResource   Type = "resource"
	TypeConstraint Type = "constraint"
	TypeRule       Type = "rule"
	TypePin        Type = "pin"
	TypeRevert     Type = "revert"
	TypeCommit     Type = "commit"
)

// Via says how a change arrived.
type Via string

// The ways a change can arrive.
const (
	ViaUser      Via = "user"
	ViaAgent     Via = "agent"
	ViaImport    Via = "import"
	ViaInference Via = "inference"
)

// Actor is the party behind an event and how its change arrived.
type Actor struct {
	Party model.PartyID `json:"party"`
	Via   Via           `json:"via"`
}

// Cause links an inferred event to the rule and the original event that
// produced it. Present exactly when Actor.Via is ViaInference.
type Cause struct {
	RuleID  string `json:"rule_id"`
	EventID string `json:"event_id"`
}

// Status is the outcome of a change.
type Status string

// The outcomes.
const (
	Applied  Status = "applied"
	Rejected Status = "rejected"
)

// Reason says why an event was rejected.
type Reason string

// The rejection reasons.
const (
	ReasonConstraintViolation Reason = "constraint-violation"
	ReasonNoRulesInForce      Reason = "no-rules-in-force"
	ReasonInvalidChange       Reason = "invalid-change"
	ReasonChangeRejected      Reason = "change-rejected"
)

// Outcome is applied or rejected. Reason is set exactly when rejected, and
// Detail only then, as optional free text.
type Outcome struct {
	Status Status `json:"status"`
	Reason Reason `json:"reason,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// Result is the result of one evaluated constraint.
type Result string

// The constraint results.
const (
	Pass Result = "pass"
	Fail Result = "fail"
)

// Constraints maps each enabled constraint that was evaluated for the event
// to its result. It is always written, as {} when none was evaluated.
type Constraints map[constraint.Name]Result

// MarshalJSON writes a nil map as {}, never null.
func (c Constraints) MarshalJSON() ([]byte, error) {
	if c == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(map[constraint.Name]Result(c))
}

// Head is the position of the last event of a log: its seq and hash, or seq
// 0 and the all-zero digest for an empty log.
type Head struct {
	Seq  uint64        `json:"seq"`
	Hash digest.Digest `json:"hash"`
}

// EmptyHead is the head of an empty log.
var EmptyHead = Head{Seq: 0, Hash: digest.Zero}

// Event is one line of a realm's log. Payload holds the type-specific object
// (EntryPayload, ResourcePayload, ...): set it with SetPayload and read it
// with DecodePayload.
type Event struct {
	Raci        string          `json:"raci"`
	ID          string          `json:"id"`
	Seq         uint64          `json:"seq"`
	TS          string          `json:"ts"`
	Realm       model.RealmID   `json:"realm"`
	Type        Type            `json:"type"`
	ChangeID    string          `json:"change_id"`
	Actor       Actor           `json:"actor"`
	Cause       *Cause          `json:"cause,omitempty"`
	Constraints Constraints     `json:"constraints"`
	Outcome     Outcome         `json:"outcome"`
	Payload     json.RawMessage `json:"payload"`
	PrevHash    digest.Digest   `json:"prev_hash"`
	Hash        digest.Digest   `json:"hash,omitempty"`
}

// Line returns the event as one canonical JSON line, without the line feed.
func (e *Event) Line() ([]byte, error) {
	b, err := canonical.Marshal(e)
	if err != nil {
		return nil, fmt.Errorf("event %s: %w", e.ID, err)
	}
	return b, nil
}

// Seal links the event to prev and sets its hash: blake3 over its canonical
// line without the hash member, the same computation HashLine makes on a line
// read back from a log.
func (e *Event) Seal(prev digest.Digest) error {
	e.PrevHash = prev
	e.Hash = ""
	line, err := e.Line()
	if err != nil {
		return err
	}
	h, err := HashLine(line)
	if err != nil {
		return fmt.Errorf("event %s: %w", e.ID, err)
	}
	e.Hash = h
	return nil
}

// HashLine returns the hash of an event line: blake3 over the RFC 8785
// canonical JSON of the line's object with its hash member removed and
// prev_hash included (SPEC.md section 4.1). It reads the line itself, never a
// re-marshalled struct, so it covers every member the line holds.
func HashLine(line []byte) (digest.Digest, error) {
	if _, err := canonical.Transform(line); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(line, &m); err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	delete(m, "hash")
	raw, err := json.Marshal(m)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	c, err := canonical.Transform(raw)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	return digest.Sum(c), nil
}

// BodyHash returns the body_hash of a rule body: blake3 over its canonical
// JSON alone.
func BodyHash(body json.RawMessage) (digest.Digest, error) {
	c, err := canonical.Transform(body)
	if err != nil {
		return "", err
	}
	return digest.Sum(c), nil
}

// Timestamp formats t as an event ts: RFC 3339 in UTC with millisecond
// precision and the Z suffix.
func Timestamp(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

// SetPayload encodes p as the event payload.
func (e *Event) SetPayload(p any) error {
	b, err := json.Marshal(p)
	if err != nil {
		return fmt.Errorf("event %s: payload: %w", e.ID, err)
	}
	e.Payload = b
	return nil
}

// EntryOp is the operation of an entry event.
type EntryOp string

// The entry operations.
const (
	EntryAdd     EntryOp = "add"
	EntryUpdate  EntryOp = "update"
	EntryRemove  EntryOp = "remove"
	EntryReplace EntryOp = "replace"
)

// Target names the entry an entry event changes.
type Target struct {
	Activity model.ActivityID  `json:"activity"`
	Party    model.PartyID     `json:"party"`
	Resource model.ResourceRef `json:"resource"`
}

// Conflict records a stricter-wins resolution: the rule ids of the winning
// and the discarded delta (SPEC.md section 3.1).
type Conflict struct {
	Kept    string `json:"kept"`
	Dropped string `json:"dropped"`
}

// EntryPayload is the payload of a TypeEntry event. Before and After are the
// held roles in the order A, R, C, I, the empty string for none.
type EntryPayload struct {
	Op       EntryOp     `json:"op"`
	Target   Target      `json:"target"`
	Before   model.Roles `json:"before"`
	After    model.Roles `json:"after"`
	Conflict *Conflict   `json:"conflict,omitempty"`
}

// ResourceOp is the operation of a resource event.
type ResourceOp string

// The resource operations.
const (
	ResourceNew    ResourceOp = "new"
	ResourceDelete ResourceOp = "delete"
)

// ResourcePayload is the payload of a TypeResource event. The resource is a
// declaration: its id is bare and its realm is the envelope's.
type ResourcePayload struct {
	Op       ResourceOp     `json:"op"`
	Resource model.Resource `json:"resource"`
}

// ConstraintOp is the operation of a constraint event. There is no disable
// or remove: constraints are tighten-only.
type ConstraintOp string

// The constraint operations.
const (
	ConstraintEnable  ConstraintOp = "enable"
	ConstraintAddPair ConstraintOp = "add-pair"
)

// ConstraintPayload is the payload of a TypeConstraint event. Params, one
// conflict pair, is present exactly for ConstraintAddPair.
type ConstraintPayload struct {
	Constraint constraint.Name `json:"constraint"`
	Op         ConstraintOp    `json:"op"`
	Params     json.RawMessage `json:"params,omitempty"`
}

// RuleState is a SteerSpec lifecycle state.
type RuleState string

// The lifecycle states.
const (
	StateD RuleState = "D"
	StateA RuleState = "A"
	StateP RuleState = "P"
	StateI RuleState = "I"
	StateR RuleState = "R"
	StateT RuleState = "T"
)

// Transition is the lifecycle state change a rule event records. To equals
// the event's State.
type Transition struct {
	From RuleState `json:"from"`
	To   RuleState `json:"to"`
}

// RulePayload is the payload of a TypeRule event. Body is the parsed raci/1
// payload, kept raw: its shape is still moving in the spec.
type RulePayload struct {
	RuleID     string          `json:"rule_id"`
	Revision   int             `json:"revision"`
	State      RuleState       `json:"state"`
	Transition *Transition     `json:"transition,omitempty"`
	Supersedes string          `json:"supersedes,omitempty"`
	Format     string          `json:"format"`
	Body       json.RawMessage `json:"body"`
	BodyHash   digest.Digest   `json:"body_hash"`
}

// PinOp is the operation of a pin event.
type PinOp string

// PinSet is the one pin operation.
const PinSet PinOp = "set"

// PinPayload is the payload of a TypePin event.
type PinPayload struct {
	Op              PinOp         `json:"op"`
	DependencyRealm model.RealmID `json:"dependency_realm"`
	Version         string        `json:"version"`
	Digest          digest.Digest `json:"digest"`
}

// RevertPayload is the payload of a TypeRevert event, written only by a
// doctor revert. At least one member is set. Removed is the base64 of the torn
// line removed; Abandoned the change_id of the unfinished change.
type RevertPayload struct {
	Removed   string `json:"removed,omitempty"`
	Abandoned string `json:"abandoned,omitempty"`
}

// Finding is a non-blocking finding recorded on a commit marker.
type Finding struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

// Reads maps each other realm's log that a change read to its head as read.
// It is always written, as {} when no other log was read.
type Reads map[model.RealmID]Head

// MarshalJSON writes a nil map as {}, never null.
func (r Reads) MarshalJSON() ([]byte, error) {
	if r == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(map[model.RealmID]Head(r))
}

// CommitPayload is the payload of a TypeCommit event, appended last for each
// change. The change's change_id and outcome are in the envelope.
type CommitPayload struct {
	Events   []string  `json:"events"`
	Reads    Reads     `json:"reads"`
	Findings []Finding `json:"findings,omitempty"`
}
