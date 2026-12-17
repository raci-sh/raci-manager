// Package view is the .raci file (SPEC.md section 7): a materialised view of
// one realm's audit log, in canonical JSON, rebuilt and verified by replay.
// It holds RACI and nothing else: no findings, no history, no paths.
package view

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/raci-sh/raci-manager/src/canonical"
	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/digest"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/model"
)

// FileName is the name of the view file. Its log is next to it, named
// eventlog.FileName (SPEC.md section 4.1).
const FileName = ".raci"

// FormatVersion is the value of the "raci" member.
const FormatVersion = "1"

var (
	// ErrNotReplayable is returned when a view is asked of a log that cannot
	// be replayed (SPEC.md section 4.1, fail closed).
	ErrNotReplayable = errors.New("view: the log cannot be replayed")
	// ErrViewAhead is returned instead of overwriting a view whose head
	// cannot be read or is not in the log: it is the evidence that the log
	// lost or changed events, and is never rebuilt over (SPEC.md section 7).
	ErrViewAhead = errors.New("view: the view's log head is not in the log")
)

// Constraints are the constraints recorded by this realm's own events. The
// effective set along the realm path is computed at load, never embedded.
type Constraints struct {
	Enabled []constraint.Name `json:"enabled"`
	// Pairs are the conflict pairs of the realm's add-pair events, each the
	// canonical JSON of a raci-1 pair with the side that sorts first as a.
	Pairs []json.RawMessage `json:"pairs"`
}

// LogHead identifies the log state the view reflects.
type LogHead struct {
	HeadHash digest.Digest `json:"head_hash"`
	HeadSeq  uint64        `json:"head_seq"`
}

// Pin is the current version and digest of one dependency realm.
type Pin struct {
	Digest  digest.Digest `json:"digest"`
	Version string        `json:"version"`
}

// Pins maps each dependency realm to its current pin.
type Pins map[model.RealmID]Pin

// MarshalJSON writes nil as {}: the member is always an object.
func (p Pins) MarshalJSON() ([]byte, error) {
	if p == nil {
		return []byte("{}"), nil
	}
	return json.Marshal(map[model.RealmID]Pin(p))
}

// RuleInForce is a rule recorded in force in this realm's log.
type RuleInForce struct {
	BodyHash digest.Digest `json:"body_hash"`
	Revision int           `json:"revision"`
	RuleID   string        `json:"rule_id"`
}

// View is the content of a .raci file (raci-view-1).
type View struct {
	Constraints  Constraints      `json:"constraints"`
	Entries      []model.Entry    `json:"entries"`
	Log          LogHead          `json:"log"`
	Pins         Pins             `json:"pins"`
	Raci         string           `json:"raci"`
	Realm        model.RealmID    `json:"realm"`
	Resources    []model.Resource `json:"resources"`
	RulesInForce []RuleInForce    `json:"rules_in_force"`
}

// Empty returns the view of an empty log for realm.
func Empty(realm model.RealmID) View {
	return View{
		Constraints:  Constraints{Enabled: []constraint.Name{}, Pairs: []json.RawMessage{}},
		Entries:      []model.Entry{},
		Log:          LogHead{HeadHash: digest.Zero, HeadSeq: 0},
		Pins:         Pins{},
		Raci:         FormatVersion,
		Realm:        realm,
		Resources:    []model.Resource{},
		RulesInForce: []RuleInForce{},
	}
}

// Normalize puts every array in its canonical order (SPEC.md section 7):
// resources by id; entries by resource realm, resource id, activity and
// party; rules by id; enabled alphabetically, without repeats; pairs with
// their sides in order, by their canonical JSON, without repeats.
func (v *View) Normalize() error {
	v.fillNil()
	slices.SortFunc(v.Resources, func(a, b model.Resource) int { return strings.Compare(string(a.ID), string(b.ID)) })
	slices.SortFunc(v.Entries, compareEntries)
	slices.SortFunc(v.RulesInForce, func(a, b RuleInForce) int { return strings.Compare(a.RuleID, b.RuleID) })
	slices.Sort(v.Constraints.Enabled)
	v.Constraints.Enabled = slices.Compact(v.Constraints.Enabled)
	for i, p := range v.Constraints.Pairs {
		n, err := NormalizePair(p)
		if err != nil {
			return err
		}
		v.Constraints.Pairs[i] = n
	}
	slices.SortFunc(v.Constraints.Pairs, func(a, b json.RawMessage) int { return bytes.Compare(a, b) })
	v.Constraints.Pairs = slices.CompactFunc(v.Constraints.Pairs, func(a, b json.RawMessage) bool { return bytes.Equal(a, b) })
	return nil
}

// fillNil replaces nil members by empty ones, which are written as [] and {}.
func (v *View) fillNil() {
	e := Empty(v.Realm)
	if v.Constraints.Enabled == nil {
		v.Constraints.Enabled = e.Constraints.Enabled
	}
	if v.Constraints.Pairs == nil {
		v.Constraints.Pairs = e.Constraints.Pairs
	}
	if v.Entries == nil {
		v.Entries = e.Entries
	}
	if v.Pins == nil {
		v.Pins = e.Pins
	}
	if v.Resources == nil {
		v.Resources = e.Resources
	}
	if v.RulesInForce == nil {
		v.RulesInForce = e.RulesInForce
	}
}

func compareEntries(a, b model.Entry) int {
	if c := strings.Compare(string(a.Resource.Realm), string(b.Resource.Realm)); c != 0 {
		return c
	}
	if c := strings.Compare(string(a.Resource.ID), string(b.Resource.ID)); c != 0 {
		return c
	}
	if c := strings.Compare(string(a.Activity), string(b.Activity)); c != 0 {
		return c
	}
	return strings.Compare(string(a.Party), string(b.Party))
}

// NormalizePair returns the canonical JSON of a conflict pair with the side
// whose canonical JSON sorts first as a (SPEC.md section 7). The sides of a
// pair are unordered, so both orders give the same bytes.
func NormalizePair(raw json.RawMessage) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, fmt.Errorf("view: conflict pair: %w", err)
	}
	a, b := m["a"], m["b"]
	if a == nil || b == nil || m["relation"] == nil {
		return nil, errors.New("view: conflict pair: relation, a and b are required")
	}
	ca, err := canonical.Transform(a)
	if err != nil {
		return nil, fmt.Errorf("view: conflict pair: %w", err)
	}
	cb, err := canonical.Transform(b)
	if err != nil {
		return nil, fmt.Errorf("view: conflict pair: %w", err)
	}
	if bytes.Compare(ca, cb) > 0 {
		ca, cb = cb, ca
	}
	m["a"], m["b"] = ca, cb
	return canonical.Marshal(m)
}

// Marshal normalizes v and returns its canonical JSON, the exact bytes of a
// .raci file. The same log always yields byte-identical files.
func (v *View) Marshal() ([]byte, error) {
	if err := v.Normalize(); err != nil {
		return nil, err
	}
	return canonical.Marshal(v)
}

// ReadHead reads the log head of a .raci file. It fails when the head
// cannot be read: the file is not JSON, has no valid log member, or pairs
// head_seq 0 with another digest than the zero one, or the reverse.
func ReadHead(data []byte) (LogHead, error) {
	var doc struct {
		Log *LogHead `json:"log"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return LogHead{}, fmt.Errorf("view: %w", err)
	}
	switch h := doc.Log; {
	case h == nil:
		return LogHead{}, errors.New("view: no log member")
	case !h.HeadHash.Valid():
		return LogHead{}, fmt.Errorf("view: head_hash %q", h.HeadHash)
	case (h.HeadSeq == 0) != (h.HeadHash == digest.Zero):
		return LogHead{}, errors.New("view: head_hash is the zero digest exactly at head_seq 0")
	default:
		return *h, nil
	}
}

// Position is where a view's head is in its log.
type Position int

// The positions.
const (
	// Current: the head is the log's last event, or both are empty.
	Current Position = iota
	// Stale: the head is an earlier event of the log, or the empty head
	// of a log that has events. Rebuild by replay.
	Stale
	// Ahead: the head is not in the log (view-ahead).
	Ahead
)

// In places h in a log whose lines have the given heads, in order (as
// eventlog.Result.Heads).
func (h LogHead) In(heads []event.Head) Position {
	if h.HeadSeq == 0 {
		if len(heads) == 0 {
			return Current
		}
		return Stale
	}
	for i, l := range heads {
		if l.Seq == h.HeadSeq && l.Hash == h.HeadHash {
			if i == len(heads)-1 {
				return Current
			}
			return Stale
		}
	}
	return Ahead
}

// Build replays a log as read and returns its view. It fails closed with
// ErrNotReplayable when the log has a problem of its own or replay finds one
// (SPEC.md section 4.1). ancestors is as for Replay.
func Build(realm model.RealmID, res eventlog.Result, ancestors Lookup) (View, error) {
	if !res.Intact() {
		p := res.Problems[0]
		return View{}, fmt.Errorf("%w: line %d: %s: %s", ErrNotReplayable, p.Line, p.Code, p.Detail)
	}
	r := Replay(realm, res.Events, ancestors)
	if !r.Replayable() {
		p := r.Problems[0]
		return View{}, fmt.Errorf("%w: seq %d: %s: %s", ErrNotReplayable, p.Seq, p.Code, p.Detail)
	}
	return r.View, nil
}

// Rebuild writes the view of a log as read to path, replacing the file
// atomically. It refuses a log that cannot be replayed (ErrNotReplayable)
// and never overwrites a view whose head cannot be read or is not in the log
// (ErrViewAhead). The caller holds the log exclusively (SPEC.md section 4.2).
func Rebuild(path string, realm model.RealmID, res eventlog.Result, ancestors Lookup) error {
	data, err := os.ReadFile(path)
	switch {
	case err == nil:
		h, err := ReadHead(data)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrViewAhead, err)
		}
		if h.In(res.Heads) == Ahead {
			return fmt.Errorf("%w: head seq %d", ErrViewAhead, h.HeadSeq)
		}
	case !errors.Is(err, fs.ErrNotExist):
		return fmt.Errorf("view: %w", err)
	}
	v, err := Build(realm, res, ancestors)
	if err != nil {
		return err
	}
	return WriteFile(path, &v)
}

// WriteFile writes the canonical bytes of v to path atomically: a crash
// leaves either the old file or the new one.
func WriteFile(path string, v *View) (err error) {
	data, err := v.Marshal()
	if err != nil {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, filepath.Base(path)+".*.tmp")
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	defer func() {
		if err != nil {
			_ = os.Remove(tmp.Name())
		}
	}()
	// The mode of the log, not CreateTemp's 0600.
	if err = tmp.Chmod(0o644); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("view: %w", err)
	}
	if _, err = tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("view: %w", err)
	}
	if err = tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("view: %w", err)
	}
	if err = tmp.Close(); err != nil {
		return fmt.Errorf("view: %w", err)
	}
	if err = os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("view: %w", err)
	}
	return syncDir(dir)
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("view: %w", err)
	}
	return nil
}
