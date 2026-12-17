package logtest

import (
	"testing"

	"github.com/raci-sh/raci-manager/src/event"
	"github.com/raci-sh/raci-manager/src/model"
)

func TestBuilderWritesAnIntactLog(t *testing.T) {
	b := New(t, "com.example")
	ref := Ref("com.example", "billing")
	b.Change(NewRes("billing", "module", nil), Entry(event.EntryAdd, ref, "deliver", "github:bob", "", "R"))
	b.Rejected(Enable("min-ra"), AddPair(`{"a":{"roles":"A"},"b":{"roles":"R"},"relation":"any"}`))
	b.Change(Pin("sh.raci", "1.0.5", DigestA), Rule(t, "sh.raci:A-001", 0, event.StateP), Rule(t, "RACIMGT-001", 1, event.StateP))
	cid, _ := b.Unfinished(DelRes("billing", "module", &model.ResourceRef{Realm: "com", ID: "root"}))
	b.Change(Revert(cid))

	res := b.Read()
	if len(res.Events) != len(b.Events) || res.Head.Seq != 13 {
		t.Fatalf("read back %d events, head %+v", len(res.Events), res.Head)
	}
	rejected := res.Events[3:6]
	if rejected[0].Outcome.Reason != event.ReasonInvalidChange || rejected[1].Outcome.Reason != event.ReasonChangeRejected ||
		rejected[2].Outcome != rejected[0].Outcome {
		t.Errorf("rejected change: %+v", rejected)
	}
	if res.Events[7].Actor.Via != event.ViaImport || res.Events[8].Actor.Via != event.ViaUser {
		t.Error("only qualified rules are imported")
	}
	if first := b.UUID(); first == b.UUID() {
		t.Error("UUIDs repeat")
	}
}
