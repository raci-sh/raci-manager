// Package verify holds the verification report of SPEC.md section 7.1.
// Findings are computed on demand and never persisted in the .raci view.
package verify

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"slices"

	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/model"
	"github.com/raci-sh/raci-manager/src/view"
)

// Code identifies a kind of finding.
type Code string

// The finding codes, a closed set (SPEC.md section 7.1).
const (
	HashMismatch        Code = "hash-mismatch"
	SeqMismatch         Code = "seq-mismatch"
	UnsupportedVersion  Code = "unsupported-version"
	PinMismatch         Code = "pin-mismatch"
	PinDowngrade        Code = "pin-downgrade"
	TornLine            Code = "torn-line"
	ViewAhead           Code = "view-ahead"
	DanglingReference   Code = "dangling-reference"
	ViewMismatch        Code = "view-mismatch"
	StaleView           Code = "stale-view"
	UnrecordedRule      Code = "unrecorded-rule"
	IncompleteChange    Code = "incomplete-change"
	NoMatchingRule      Code = "no-matching-rule"
	DescendantViolation Code = "descendant-violation"
	TreeViolation       Code = "tree-violation"
	ReadMismatch        Code = "read-mismatch"
)

// Severity of a finding.
type Severity string

// The severities.
const (
	Error   Severity = "error"
	Warning Severity = "warning"
)

// DefaultSeverity maps each code to its fixed severity.
var DefaultSeverity = map[Code]Severity{
	HashMismatch:        Error,
	SeqMismatch:         Error,
	UnsupportedVersion:  Error,
	PinMismatch:         Error,
	PinDowngrade:        Error,
	TornLine:            Error,
	ViewAhead:           Error,
	DanglingReference:   Error,
	ViewMismatch:        Error,
	StaleView:           Warning,
	UnrecordedRule:      Error,
	IncompleteChange:    Error,
	NoMatchingRule:      Warning,
	DescendantViolation: Error,
	TreeViolation:       Error,
	ReadMismatch:        Error,
}

// Finding is one verification finding.
type Finding struct {
	Code     Code          `json:"code"`
	Severity Severity      `json:"severity"`
	Realm    model.RealmID `json:"realm"`
	Detail   string        `json:"detail"`
}

// Report is the output of `raci verify` (raci-report-1).
type Report struct {
	Realm    model.RealmID `json:"realm"`
	LogHead  eventlog.Head `json:"log_head"`
	Findings []Finding     `json:"findings"`
}

// NewReport returns an empty report for realm at head.
func NewReport(realm model.RealmID, head eventlog.Head) *Report {
	return &Report{Realm: realm, LogHead: head, Findings: []Finding{}}
}

// Add records a finding with the code's fixed severity.
func (r *Report) Add(code Code, realm model.RealmID, detail string) {
	r.Findings = append(r.Findings, Finding{Code: code, Severity: DefaultSeverity[code], Realm: realm, Detail: detail})
}

// Sort puts the findings in their canonical order: by severity, errors
// first, then code, realm and detail.
func (r *Report) Sort() {
	rank := func(s Severity) int {
		if s == Error {
			return 0
		}
		return 1
	}
	slices.SortFunc(r.Findings, func(a, b Finding) int {
		return cmp.Or(
			cmp.Compare(rank(a.Severity), rank(b.Severity)),
			cmp.Compare(a.Code, b.Code),
			cmp.Compare(a.Realm, b.Realm),
			cmp.Compare(a.Detail, b.Detail),
		)
	})
}

// HasErrors reports whether any finding is an error.
func (r *Report) HasErrors() bool {
	return slices.ContainsFunc(r.Findings, func(f Finding) bool { return f.Severity == Error })
}

// ExitCode is the exit code of `raci verify` for the report: 0 with no
// error finding, 1 with at least one. A usage or configuration error, where
// no report is produced, is 2 and is the caller's.
func (r *Report) ExitCode() int {
	if r.HasErrors() {
		return 1
	}
	return 0
}

// Check verifies the log of realm as read, and its view when viewData is
// not nil, and returns the sorted report. ancestors is as for view.Replay.
//
// It reports the log's own problems; when every line of the log was read
// as a version 1 event (no hash-mismatch, no unsupported-version), what
// replay finds and the findings of applied commit markers, as recorded; and
// view-ahead, stale-view and view-mismatch. Beside an unsupported-version,
// only the codes SPEC.md section 4.1 allows appear. For a log that can be
// replayed, a view is compared with a replay up to its head, which must be a
// commit marker or the empty head (RACIFILE-055, 056).
// unrecorded-rule, descendant-violation, tree-violation and read-mismatch
// need rule sources and other realms' logs, and are not computed yet.
func Check(realm model.RealmID, res eventlog.Result, viewData []byte, ancestors view.Lookup) *Report {
	r := NewReport(realm, res.Head)
	allRead := true
	for _, p := range res.Problems {
		r.Add(Code(p.Code), realm, fmt.Sprintf("line %d: %s", p.Line, p.Detail))
		if p.Code == eventlog.HashMismatch || p.Code == eventlog.UnsupportedVersion {
			allRead = false
		}
	}
	replayable := false
	if allRead {
		rr := view.Replay(realm, res.Events, ancestors)
		replayable = res.Intact() && rr.Replayable()
		for _, p := range rr.Problems {
			r.Add(Code(p.Code), realm, fmt.Sprintf("seq %d: %s", p.Seq, p.Detail))
		}
		for _, f := range rr.Findings {
			r.Add(Code(f.Finding.Code), realm, f.Finding.Detail)
		}
	}
	if viewData != nil {
		chainChecked := !slices.ContainsFunc(res.Problems, func(p eventlog.Problem) bool { return p.Code == eventlog.HashMismatch })
		r.checkView(res, viewData, chainChecked, replayable, ancestors)
	}
	r.Sort()
	return r
}

func (r *Report) checkView(res eventlog.Result, data []byte, chainChecked, replayable bool, ancestors view.Lookup) {
	h, err := view.ReadHead(data)
	if err != nil {
		r.Add(ViewAhead, r.Realm, fmt.Sprintf("the view's log head cannot be read: %v", err))
		return
	}
	switch h.In(res.Heads) {
	case view.Ahead:
		// Past a hash-mismatch the rest of the log is unread: a head there
		// may be in it.
		if chainChecked || h.HeadSeq <= res.Head.Seq {
			r.Add(ViewAhead, r.Realm, fmt.Sprintf("the view's head, seq %d, is not in the log", h.HeadSeq))
		}
	case view.Stale:
		r.Add(StaleView, r.Realm, fmt.Sprintf("the view reflects seq %d, the log is at seq %d", h.HeadSeq, res.Head.Seq))
		if replayable {
			r.compare(res, data, h, ancestors)
		}
	case view.Current:
		if replayable {
			r.compare(res, data, h, ancestors)
		}
	}
}

// compare replays the log up to the view's head and reports view-mismatch
// when the view differs. The log can be replayed, so it is intact and its
// event at seq n is Events[n-1].
func (r *Report) compare(res eventlog.Result, data []byte, h view.LogHead, ancestors view.Lookup) {
	events := res.Events[:h.HeadSeq]
	if n := len(events); n > 0 && events[n-1].Type != event.TypeCommit {
		r.Add(ViewMismatch, r.Realm, fmt.Sprintf("the view's head, seq %d, is not a commit marker", h.HeadSeq))
		return
	}
	rr := view.Replay(r.Realm, events, ancestors)
	want, err := rr.View.Marshal()
	if err != nil || !bytes.Equal(want, data) {
		r.Add(ViewMismatch, r.Realm, fmt.Sprintf("replaying the log up to seq %d gives other bytes than the view", h.HeadSeq))
	}
}

// Log verifies a realm's log without its view, as Check with no view and
// no ancestors.
func Log(realm model.RealmID, log *eventlog.Log) (*Report, error) {
	res, err := log.Read()
	if err != nil {
		return nil, err
	}
	return Check(realm, res, nil, nil), nil
}

// Files verifies the log and the view of realm at the given paths. A
// missing log is empty, and a missing view is not checked.
func Files(realm model.RealmID, logPath, viewPath string, ancestors view.Lookup) (*Report, error) {
	res, err := eventlog.Open(logPath).Read()
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(viewPath)
	if errors.Is(err, fs.ErrNotExist) {
		data, err = nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("verify: %w", err)
	}
	return Check(realm, res, data, ancestors), nil
}
