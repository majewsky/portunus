// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapmodel

import (
	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto/grammars"
	"github.com/majewsky/portunus/internal/ldapschema"
)

var (
	_ ldapschema.Entry = StaticEntry{}
	_ ldapschema.Entry = GroupEntry{}
	_ ldapschema.Entry = UserEntry{}
)

////////////////////////////////////////////////////////////////////////////////
// type StaticEntry

// StaticEntry is a static [ldapschema.Entry] that is populated once at program launch.
type StaticEntry struct {
	RelativeDN grammars.RelativeDN

	// if this is not set...
	Subordinates []ldapschema.Entry
	// ...then these may be set
	GetSubordinateFunc  func(rdn grammars.RelativeDN) ldapschema.Entry
	AllSubordinatesFunc func() []ldapschema.Entry
}

// RelativeDN implements the [ldapschema.Entry] interface.
func (s StaticEntry) GetRelativeDN() grammars.RelativeDN {
	return s.RelativeDN
}

// GetSubordinate implements the [ldapschema.Entry] interface.
func (s StaticEntry) GetSubordinate(rdn grammars.RelativeDN) ldapschema.Entry {
	if s.GetSubordinateFunc != nil {
		return s.GetSubordinateFunc(rdn)
	}
	for _, sub := range s.Subordinates {
		if rdn.IsEqualTo(sub.GetRelativeDN()) {
			return sub
		}
	}
	return nil
}

// AllSubordinates implements the [ldapschema.Entry] interface.
func (s StaticEntry) AllSubordinates() []ldapschema.Entry {
	if s.AllSubordinatesFunc != nil {
		return s.AllSubordinatesFunc()
	}
	return s.Subordinates
}

////////////////////////////////////////////////////////////////////////////////
// type GroupEntry

// GroupEntry is an [ldapschema.Entry] representing a [core.Group].
type GroupEntry struct {
	core.Group
	IsPosixGroup bool // false below ou=groups, true below ou=posix-groups
}

func getGroupFunc(nexus core.Nexus, onlyPosixGroups bool) func(grammars.RelativeDN) ldapschema.Entry {
	return func(rdn grammars.RelativeDN) ldapschema.Entry {
		name, ok := rdn.ExpectOneDescriptor("cn")
		if !ok {
			return nil
		}
		group, ok := nexus.FindGroup(func(g core.Group) bool { return g.Name == name })
		if !ok {
			return nil
		}
		if onlyPosixGroups && group.PosixGID == nil {
			return nil
		}
		return GroupEntry{group, onlyPosixGroups}
	}
}

func allGroupsFunc(nexus core.Nexus, onlyPosixGroups bool) func() []ldapschema.Entry {
	return func() []ldapschema.Entry {
		groups := nexus.ListGroups()
		result := make([]ldapschema.Entry, len(groups))
		for idx, g := range groups {
			if onlyPosixGroups && g.PosixGID == nil {
				continue
			}
			result[idx] = GroupEntry{g, onlyPosixGroups}
		}
		return result
	}
}

// RelativeDN implements the [ldapschema.Entry] interface.
func (g GroupEntry) GetRelativeDN() grammars.RelativeDN {
	return rdn("cn", g.Name)
}

// GetSubordinate implements the [ldapschema.Entry] interface.
func (g GroupEntry) GetSubordinate(rdn grammars.RelativeDN) ldapschema.Entry {
	return nil
}

// AllSubordinates implements the [ldapschema.Entry] interface.
func (g GroupEntry) AllSubordinates() []ldapschema.Entry {
	return nil
}

////////////////////////////////////////////////////////////////////////////////
// type UserEntry

// UserEntry is an [ldapschema.Entry] representing a [core.User].
type UserEntry struct {
	core.User
}

func getUserFunc(nexus core.Nexus) func(grammars.RelativeDN) ldapschema.Entry {
	return func(rdn grammars.RelativeDN) ldapschema.Entry {
		loginName, ok := rdn.ExpectOneDescriptor("uid")
		if !ok {
			return nil
		}
		user, ok := nexus.FindUser(func(u core.User) bool { return u.LoginName == loginName })
		if !ok {
			return nil
		}
		return UserEntry{user.User}
	}
}

func allUsersFunc(nexus core.Nexus) func() []ldapschema.Entry {
	return func() []ldapschema.Entry {
		users := nexus.ListUsers()
		result := make([]ldapschema.Entry, len(users))
		for idx, u := range users {
			result[idx] = UserEntry{u}
		}
		return result
	}
}

// RelativeDN implements the [ldapschema.Entry] interface.
func (u UserEntry) GetRelativeDN() grammars.RelativeDN {
	return rdn("uid", u.LoginName)
}

// GetSubordinate implements the [ldapschema.Entry] interface.
func (u UserEntry) GetSubordinate(rdn grammars.RelativeDN) ldapschema.Entry {
	return nil
}

// AllSubordinates implements the [ldapschema.Entry] interface.
func (u UserEntry) AllSubordinates() []ldapschema.Entry {
	return nil
}
