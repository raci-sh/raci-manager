package view

import (
	"testing"

	"github.com/raci-sh/raci-manager/src/constraint"
	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/eventlog"
	"github.com/raci-sh/raci-manager/src/internal/logtest"
	"github.com/raci-sh/raci-manager/src/model"
)

const realm model.RealmID = "com.example"

type draft = logtest.Draft

// logBuilder is a logtest.Builder of realm's log.
type logBuilder struct{ *logtest.Builder }

func newLog(t *testing.T) *logBuilder { return &logBuilder{logtest.New(t, realm)} }

func (b *logBuilder) event(cid string, d draft) *event.Event { return b.Event(cid, d) }
func (b *logBuilder) unfinished(ds ...draft) (string, []string) {
	return b.Unfinished(ds...)
}
func (b *logBuilder) change(ds ...draft) string   { return b.Change(ds...) }
func (b *logBuilder) rejected(ds ...draft) string { return b.Rejected(ds...) }
func (b *logBuilder) data() []byte                { return b.Data() }
func (b *logBuilder) read() eventlog.Result       { return b.Read() }
func (b *logBuilder) commit(cid string, ids []string, o event.Outcome, fs ...event.Finding) *event.Event {
	return b.Commit(cid, ids, o, fs...)
}

func (b *logBuilder) replay(ancestors Lookup) Result {
	return Replay(realm, b.Read().Events, ancestors)
}

func own(id model.ResourceID) model.ResourceRef { return logtest.Ref(realm, id) }

var (
	newRes   = logtest.NewRes
	delRes   = logtest.DelRes
	entry    = logtest.Entry
	addPair  = logtest.AddPair
	rule     = func(t *testing.T, id string, rev int, s event.RuleState) draft { return logtest.Rule(t, id, rev, s) }
	pin      = logtest.Pin
	revert   = logtest.Revert
	ruleBody = logtest.RuleBody
	digestA  = logtest.DigestA
	digestB  = logtest.DigestB
)

func enable(c string) draft { return logtest.Enable(constraint.Name(c)) }
