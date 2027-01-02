package model

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestParseRoles(t *testing.T) {
	cases := map[string]Roles{"": "", "RA": "AR", "ARA": "AR", "ICRA": "ARCI", "c": ""}
	for in, want := range cases {
		got, err := ParseRoles(in)
		if in == "c" {
			if err == nil {
				t.Errorf("ParseRoles(%q): want error", in)
			}
			continue
		}
		if err != nil || got != want {
			t.Errorf("ParseRoles(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
}

func TestRolesHasAndBest(t *testing.T) {
	rs := Roles("RC")
	if !rs.Has(Responsible) || rs.Has(Accountable) {
		t.Errorf("Has: unexpected result for %q", rs)
	}
	if b, ok := rs.Best(); !ok || b != Responsible || b.String() != "R" {
		t.Errorf("Best(%q) = %v, %v", rs, b, ok)
	}
	if _, ok := Roles("").Best(); ok {
		t.Error("Best of empty set should be false")
	}
}

func TestResourceRefJSON(t *testing.T) {
	r := Resource{ID: "audit-1", Type: "audit", Parent: &ResourceRef{Realm: "com.example", ID: "billing"}}
	b, err := json.Marshal(r)
	if err != nil || string(b) != `{"id":"audit-1","parent":{"realm":"com.example","id":"billing"},"type":"audit"}` {
		t.Errorf("resource: %s %v", b, err)
	}
	b, _ = json.Marshal(Resource{ID: "billing", Type: "module"})
	if string(b) != `{"id":"billing","type":"module"}` {
		t.Errorf("parent must be absent when none: %s", b)
	}
	e := Entry{Activity: "deliver", Party: "github:alice", Resource: ResourceRef{Realm: "sh.raci", ID: "x"}, Roles: "AR"}
	b, _ = json.Marshal(e)
	if string(b) != `{"activity":"deliver","party":"github:alice","resource":{"realm":"sh.raci","id":"x"},"roles":"AR"}` {
		t.Errorf("entry: %s", b)
	}
}

func TestIdentifiers(t *testing.T) {
	for s, want := range map[string]bool{"sh.raci": true, "com.example.payments": true, "a": true, "a1.b2": true,
		"": false, "Sh.raci": false, "sh..raci": false, "sh.raci.": false, "1sh": false, "sh-raci": false, "sh.raci\n": false} {
		if got := ValidRealmID(RealmID(s)); got != want {
			t.Errorf("ValidRealmID(%q) = %v", s, got)
		}
	}
	for s, want := range map[string]bool{"deliver": true, "rule": true, "audit-log": true, "a1-2b": true,
		"": false, "-a": false, "a-": false, "a--b": false, "A": false, "a_b": false, "*": false, "a\n": false} {
		if got := ValidName(s); got != want {
			t.Errorf("ValidName(%q) = %v", s, got)
		}
	}
	long := strings.Repeat("é", 256)
	for s, want := range map[string]bool{"github:alice": true, "Acme Corp/≠": true, long: true, "😀": true,
		"": false, long + "x": false, "a\x00": false, "a\tb": false, "a\x7f": false, "a\n": false, "\xff": false} {
		if got := ValidOpaqueID(s); got != want {
			t.Errorf("ValidOpaqueID(%q) = %v", s, got)
		}
	}
	if !(ResourceRef{Realm: "sh.raci", ID: "x"}).Valid() || (ResourceRef{Realm: "sh.raci"}).Valid() || (ResourceRef{ID: "x"}).Valid() {
		t.Error("ResourceRef.Valid")
	}
}
