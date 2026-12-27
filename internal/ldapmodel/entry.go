// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapmodel

import (
	"cmp"
	"fmt"
	"iter"
	"slices"

	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto"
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

	AttributeValues map[string][]string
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

// GetAttributeValues implements the [ldapschema.Entry] interface.
func (s StaticEntry) GetAttributeValues(attr ldapschema.Attribute) iter.Seq[string] {
	return someOrNone(s.AttributeValues[attr.Descriptor])
}

////////////////////////////////////////////////////////////////////////////////
// type GroupEntry

// GroupEntry is an [ldapschema.Entry] representing a [core.Group].
type GroupEntry struct {
	core.Group
	LDAPSuffix   ldapproto.DN
	IsPosixGroup bool // false below ou=groups, true below ou=posix-groups
}

func getGroupFunc(nexus core.Nexus, ldapSuffix ldapproto.DN, isPosixGroup bool) func(grammars.RelativeDN) ldapschema.Entry {
	return func(rdn grammars.RelativeDN) ldapschema.Entry {
		name, ok := rdn.ExpectOneDescriptor("cn")
		if !ok {
			return nil
		}
		group, ok := nexus.FindGroup(func(g core.Group) bool { return g.Name == name })
		if !ok {
			return nil
		}
		if isPosixGroup && group.PosixGID == nil {
			return nil
		}
		return GroupEntry{group, ldapSuffix, isPosixGroup}
	}
}

func allGroupsFunc(nexus core.Nexus, ldapSuffix ldapproto.DN, isPosixGroup bool) func() []ldapschema.Entry {
	return func() []ldapschema.Entry {
		groups := nexus.ListGroups()
		result := make([]ldapschema.Entry, len(groups))
		for idx, g := range groups {
			if isPosixGroup && g.PosixGID == nil {
				continue
			}
			result[idx] = GroupEntry{g, ldapSuffix, isPosixGroup}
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

// GetAttributeValues implements the [ldapschema.Entry] interface.
func (g GroupEntry) GetAttributeValues(attr ldapschema.Attribute) iter.Seq[string] {
	switch attr.Descriptor {
	case "objectClass":
		if g.IsPosixGroup {
			return slices.Values([]string{"posixGroup", "top"})
		} else {
			return slices.Values([]string{"groupOfNames", "top"})
		}
	case "cn":
		return one(g.Name)
	case "gidNumber":
		if g.IsPosixGroup {
			return one(g.PosixGID.String())
		} else {
			return nil
		}
	case "member":
		if g.IsPosixGroup {
			return nil
		} else {
			result := make([]string, 0, len(g.MemberLoginNames))
			for name, isMember := range g.MemberLoginNames {
				if isMember {
					result = append(result, fmt.Sprintf("uid=%s,ou=users,%s", name, g.LDAPSuffix))
				}
			}
			if len(result) == 0 {
				// The `member` attribute of `groupOfNames` is a MUST attribute.
				// If the group does not have any proper members, add a dummy user to it.
				result = append(result, "cn=nobody,"+string(g.LDAPSuffix))
			}
			return slices.Values(result)
		}
	case "memberUid":
		if g.IsPosixGroup {
			result := make([]string, 0, len(g.MemberLoginNames))
			for name, isMember := range g.MemberLoginNames {
				if isMember {
					result = append(result, name)
				}
			}
			return someOrNone(result)
		} else {
			return nil
		}
	default:
		return nil
	}
}

////////////////////////////////////////////////////////////////////////////////
// type UserEntry

// UserEntry is an [ldapschema.Entry] representing a [core.User].
type UserEntry struct {
	core.User
	MemberOfGroupDNs []string
}

func newUserEntry(nexus core.Nexus, u core.User, ldapSuffix ldapproto.DN) UserEntry {
	//TODO: querying for the full list of groups here each time is inefficent; the Nexus should offer a function to build this object
	var memberOfGroupDNames []string
	for _, group := range nexus.ListGroups() {
		if group.ContainsUser(u) {
			dn := fmt.Sprintf("cn=%s,ou=groups,%s", group.Name, ldapSuffix)
			memberOfGroupDNames = append(memberOfGroupDNames, dn)
		}
	}
	return UserEntry{u, memberOfGroupDNames}
}

func getUserFunc(nexus core.Nexus, ldapSuffix ldapproto.DN) func(grammars.RelativeDN) ldapschema.Entry {
	return func(rdn grammars.RelativeDN) ldapschema.Entry {
		loginName, ok := rdn.ExpectOneDescriptor("uid")
		if !ok {
			return nil
		}
		user, ok := nexus.FindUser(func(u core.User) bool { return u.LoginName == loginName })
		if !ok {
			return nil
		}
		return newUserEntry(nexus, user.User, ldapSuffix)
	}
}

func allUsersFunc(nexus core.Nexus, ldapSuffix ldapproto.DN) func() []ldapschema.Entry {
	return func() []ldapschema.Entry {
		users := nexus.ListUsers()
		result := make([]ldapschema.Entry, len(users))
		for idx, u := range users {
			result[idx] = newUserEntry(nexus, u, ldapSuffix)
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

// GetAttributeValues implements the [ldapschema.Entry] interface.
func (u UserEntry) GetAttributeValues(attr ldapschema.Attribute) iter.Seq[string] {
	if u.POSIX != nil {
		switch attr.Descriptor {
		case "uidNumber":
			return one(u.POSIX.UID.String())
		case "gidNumber":
			return one(u.POSIX.GID.String())
		case "homeDirectory":
			return one(u.POSIX.HomeDirectory)
		case "loginShell":
			return oneOrNone(u.POSIX.LoginShell)
		case "gecos":
			return one(cmp.Or(u.POSIX.GECOS, u.FullName()))
		}
	}
	switch attr.Descriptor {
	case "objectClass":
		result := []string{"inetOrgPerson", "organizationalPerson", "person", "top", "portunusPerson"}
		if u.POSIX != nil {
			result = append(result, "posixAccount")
		}
		return slices.Values(result)
	case "cn":
		return one(u.FullName())
	case "givenName":
		return one(u.GivenName)
	case "isMemberOf":
		return someOrNone(u.MemberOfGroupDNs)
	case "mail":
		return oneOrNone(u.EMailAddress)
	case "sn":
		return one(u.FamilyName)
	case "sshPublicKey":
		return someOrNone(u.SSHPublicKeys)
	case "uid":
		return one(u.LoginName)
	case "userPassword":
		return one(u.PasswordHash)
	default:
		return nil
	}
}

func one(value string) iter.Seq[string] {
	return slices.Values([]string{value}) // TODO: optimize?
}

func oneOrNone(value string) iter.Seq[string] {
	if value == "" {
		return nil
	} else {
		return one(value)
	}
}

func someOrNone(values []string) iter.Seq[string] {
	if len(values) == 0 {
		return nil
	} else {
		return slices.Values(values)
	}
}
