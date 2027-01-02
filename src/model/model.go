// Package model holds the RACI core model (SPEC.md section 1): realms,
// parties, activities, resources and the entries that bind a party to a set
// of roles for an activity on a resource.
package model

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"
)

// Role is one of the four RACI roles.
type Role byte

// The four roles, in precedence order (A > R > C > I).
const (
	Accountable Role = 'A'
	Responsible Role = 'R'
	Consulted   Role = 'C'
	Informed    Role = 'I'
)

// Precedence lists the roles from strongest to weakest. It is also the
// order in which roles are written in a Roles string.
var Precedence = []Role{Accountable, Responsible, Consulted, Informed}

// String returns the single-letter form of the role.
func (r Role) String() string { return string(r) }

// Valid reports whether r is one of A, R, C or I.
func (r Role) Valid() bool {
	return r == Accountable || r == Responsible || r == Consulted || r == Informed
}

// Roles is a set of roles written as a string in precedence order, such as
// "AR". The empty string is the empty set. The data model is permissive: a
// party may hold several roles on the same activity and resource; strictness
// is a constraint (package constraint), not part of the schema.
type Roles string

// ParseRoles validates s and returns it in canonical order without
// duplicates, so "RA" and "ARA" both become "AR".
func ParseRoles(s string) (Roles, error) {
	var seen [4]bool
	for i := 0; i < len(s); i++ {
		r := Role(s[i])
		if !r.Valid() {
			return "", fmt.Errorf("invalid role %q in %q", s[i], s)
		}
		seen[index(r)] = true
	}
	var b strings.Builder
	for i, r := range Precedence {
		if seen[i] {
			b.WriteByte(byte(r))
		}
	}
	return Roles(b.String()), nil
}

// Has reports whether the set contains role.
func (rs Roles) Has(role Role) bool {
	return strings.IndexByte(string(rs), byte(role)) >= 0
}

// Best returns the strongest role in the set, and false for an empty set.
func (rs Roles) Best() (Role, bool) {
	if rs == "" {
		return 0, false
	}
	return Role(rs[0]), true
}

func index(r Role) int {
	for i, p := range Precedence {
		if p == r {
			return i
		}
	}
	return -1
}

// RealmID identifies a realm, matching a SteerSpec realm id (e.g. "sh.raci").
type RealmID string

// PartyID identifies a human or agent party. It is opaque (SPEC.md section
// 1.1), conventionally prefixed by its namespace, as in "github:alice".
type PartyID string

// ActivityID names an activity carried out on a resource (e.g. "deliver").
type ActivityID string

// ResourceID identifies a resource within a realm. It is opaque.
type ResourceID string

// ResourceRef is a reference to a resource: always its realm and id (SPEC.md
// section 1.1). It resolves to that one resource, never by a search for the id.
type ResourceRef struct {
	Realm RealmID    `json:"realm"`
	ID    ResourceID `json:"id"`
}

// Valid reports whether both the realm and the id are well formed.
func (r ResourceRef) Valid() bool {
	return ValidRealmID(r.Realm) && ValidOpaqueID(string(r.ID))
}

// Resource is the declaration of a resource. Its realm is that of the event
// or view that holds it, so its id is bare; its parent is a reference.
type Resource struct {
	ID     ResourceID   `json:"id"`
	Parent *ResourceRef `json:"parent,omitempty"`
	Type   string       `json:"type"`
}

// Entry binds a party to a set of roles for an activity on a resource.
type Entry struct {
	Activity ActivityID  `json:"activity"`
	Party    PartyID     `json:"party"`
	Resource ResourceRef `json:"resource"`
	Roles    Roles       `json:"roles"`
}

var (
	realmIDPattern = regexp.MustCompile(`^[a-z][a-z0-9]*(\.[a-z][a-z0-9]*)*$`)
	namePattern    = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)
)

// ValidRealmID reports whether id is a SteerSpec realm id (SPEC.md section 1.1).
func ValidRealmID(id RealmID) bool { return realmIDPattern.MatchString(string(id)) }

// ValidName reports whether s is a kebab-case name, the form of activities and
// resource types (SPEC.md section 1.1).
func ValidName(s string) bool { return namePattern.MatchString(s) }

// ValidOpaqueID reports whether s is a valid party or resource id: valid
// UTF-8 of 1 to 256 code points with no control character (U+0000 to U+001F,
// U+007F).
func ValidOpaqueID(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	n := 0
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
		n++
	}
	return n >= 1 && n <= 256
}
