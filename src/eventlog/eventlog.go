// Package eventlog stores a realm's audit log offline: one JSONL file per
// realm, next to its .raci view, with the CLI as its only writer (SPEC.md
// sections 4.1 and 4.2). Each line is one event in canonical JSON followed by
// a line feed, and the events form a hash chain through prev_hash, with seq
// running from 1 without gap or repeat.
//
// The unit of the log is the raw line: the chain is checked on the bytes of
// each line, never on a re-marshalled struct.
package eventlog

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"

	"github.com/raci-sh/raci-manager/src/event"
)

// FileName is the log of a realm: its view's name with .jsonl appended.
const FileName = ".raci.jsonl"

// ErrDamaged is returned when appending to a log that has a problem of its
// own (SPEC.md section 4.1, fail closed): nothing appends to it.
var ErrDamaged = errors.New("eventlog: log is damaged")

// Head is the position of the last event of a log.
type Head = event.Head

// EmptyHead is the head of an empty log: seq 0 and the all-zero digest.
var EmptyHead = event.EmptyHead

// Code identifies a problem of a log. The values are the finding codes of
// SPEC.md section 7.1.
type Code string

// The problems a log can have on its own.
const (
	HashMismatch       Code = "hash-mismatch"
	SeqMismatch        Code = "seq-mismatch"
	TornLine           Code = "torn-line"
	UnsupportedVersion Code = "unsupported-version"
)

// Problem is one problem of a log, at a 1-based line number.
type Problem struct {
	Code   Code
	Line   int
	Detail string
}

// Result is a log as read and checked.
type Result struct {
	// Events are the version 1 events of the log, in order, up to the first
	// hash-mismatch.
	Events []event.Event
	// Head is the seq and hash of the last line that chains, or EmptyHead.
	Head Head
	// Heads are the seq and hash of every line that chains, in order, of
	// every format version: where a view's head can be looked up.
	Heads []Head
	// Problems lists what makes the log unreplayable, in line order.
	Problems []Problem
	// Torn holds the bytes of a last line without its line feed, if any.
	Torn []byte
}

// Intact reports whether the log has none of the problems that Check finds.
// That is necessary for replay but not sufficient: replay also needs every
// change complete and no pin-mismatch, pin-downgrade or dangling-reference,
// which only replay can tell (SPEC.md section 4.1).
func (r Result) Intact() bool { return len(r.Problems) == 0 }

// Log is a per-realm JSONL event log.
type Log struct {
	path string
}

// Open returns the log at path. The file need not exist yet: a missing log is
// an empty log.
func Open(path string) *Log { return &Log{path: path} }

// Path returns the file path of the log.
func (l *Log) Path() string { return l.path }

// Read reads the log and checks it with Check.
func (l *Log) Read() (Result, error) {
	data, err := os.ReadFile(l.path)
	if errors.Is(err, fs.ErrNotExist) {
		return Check(nil), nil
	}
	if err != nil {
		return Result{}, fmt.Errorf("eventlog: %w", err)
	}
	return Check(data), nil
}

// Check splits the content of a log file into lines and checks them:
//
//   - a last line without its line feed is torn-line, and is not an event;
//   - a line that is not canonical JSON with a valid header (blank lines and
//     repeated members included), a prev_hash that does not link, a hash that
//     does not match the line, or a version 1 line that is not a valid event
//     is hash-mismatch. Only the first is reported, as every later line
//     chains from it, and no event past it is read;
//   - along the whole log, the seq of each line with a valid header follows
//     the one before, from 1; a line that is not an event has none. The first
//     that does not is seq-mismatch, reported once (SPEC.md section 4.2);
//   - the first line of a version other than 1 before the chain breaks is
//     unsupported-version, reported once; its chain is still checked.
func Check(data []byte) Result {
	r := Result{Head: EmptyHead}
	if len(data) == 0 {
		return r
	}
	lines := bytes.Split(data, []byte("\n"))
	if last := lines[len(lines)-1]; len(last) > 0 {
		r.Torn = last
	}
	lines = lines[:len(lines)-1]

	seqReported, versionReported, broken := false, false, false
	var seq uint64
	for i, line := range lines {
		no := i + 1
		h, err := event.ParseHeader(line)
		if err == nil {
			if h.Seq != seq+1 && !seqReported {
				r.add(SeqMismatch, no, fmt.Sprintf("seq %d follows %d", h.Seq, seq))
				seqReported = true
			}
			seq = h.Seq
		}
		if broken {
			continue
		}
		e, detail := r.chain(line, h, err)
		if detail != "" {
			r.add(HashMismatch, no, detail)
			broken = true
			continue
		}
		if h.Raci != event.FormatVersion {
			if !versionReported {
				r.add(UnsupportedVersion, no, fmt.Sprintf("event format version %q", h.Raci))
				versionReported = true
			}
		} else {
			r.Events = append(r.Events, e)
		}
		r.Head = Head{Seq: h.Seq, Hash: h.Hash}
		r.Heads = append(r.Heads, r.Head)
	}
	if r.Torn != nil {
		r.add(TornLine, len(lines)+1, "the last line has no line feed")
	}
	return r
}

// chain checks that a line links to the head and matches its hash, and
// parses it if it is of version 1. It returns why the line breaks the chain,
// or "".
func (r *Result) chain(line []byte, h event.Header, err error) (event.Event, string) {
	switch {
	case err != nil:
		return event.Event{}, err.Error()
	case h.PrevHash != r.Head.Hash:
		return event.Event{}, "prev_hash does not match the previous event's hash"
	}
	if got, err := event.HashLine(line); err != nil || got != h.Hash {
		return event.Event{}, "hash does not match the line"
	}
	if h.Raci != event.FormatVersion {
		return event.Event{}, ""
	}
	e, err := event.Parse(line)
	if err != nil {
		return event.Event{}, err.Error()
	}
	return e, ""
}

func (r *Result) add(code Code, line int, detail string) {
	r.Problems = append(r.Problems, Problem{Code: code, Line: line, Detail: detail})
}

// Append chains events after the log's head, setting each one's seq and
// prev_hash and sealing it, and writes them all in one write, one canonical
// line each. Every event must be a valid version 1 event, or nothing is
// written (event.ErrInvalid). A log that is not Intact is never appended to
// (ErrDamaged). Append checks neither change completeness nor locks: the
// caller appends whole changes and serialises writers.
func (l *Log) Append(events ...*event.Event) error {
	if len(events) == 0 {
		return nil
	}
	r, err := l.Read()
	if err != nil {
		return err
	}
	if !r.Intact() {
		return fmt.Errorf("%w: %s line %d: %s", ErrDamaged, r.Problems[0].Code, r.Problems[0].Line, r.Problems[0].Detail)
	}
	var buf bytes.Buffer
	prev := r.Head
	for _, e := range events {
		e.Seq = prev.Seq + 1
		if err := e.Seal(prev.Hash); err != nil {
			return err
		}
		line, err := e.Line()
		if err != nil {
			return err
		}
		if _, err := event.Parse(line); err != nil {
			return fmt.Errorf("eventlog: event %s: %w", e.ID, err)
		}
		buf.Write(line)
		buf.WriteByte('\n')
		prev = Head{Seq: e.Seq, Hash: e.Hash}
	}
	return l.write(buf.Bytes())
}

func (l *Log) write(b []byte) error {
	f, err := os.OpenFile(l.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("eventlog: %w", err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return fmt.Errorf("eventlog: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("eventlog: %w", err)
	}
	return f.Close()
}
