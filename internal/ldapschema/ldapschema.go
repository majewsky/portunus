// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

// Package ldapschema contains declarations for the Directory Information Tree (DIT) according to [RFC 4512],
// including user attributes and object classes [RFC 4519] as well as syntaxes and matching rules [RFC 4517].
package ldapschema

import (
	"iter"

	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/ldapproto/grammars"
)

// Entry is the generic interface for different types of entries in the DIT.
type Entry interface {
	GetRelativeDN() grammars.RelativeDN
	GetSubordinate(rdn grammars.RelativeDN) Entry // returns nil if no such entry
	AllSubordinates() []Entry
	GetAttributeValues(attr Attribute) iter.Seq[string] // returns nil if no such attribute
}

// LookupEntry traverses below the given root entry to find the entry with the given DN.
//
// If the entry exists, the matchedDN return value will be equal to dn.
// Otherwise, nil is returned and matchedDN is set to the name of the last entry used in finding the object.
// This value can be reported in result messages [RFC 4511, section 4.1.9] if the requester has access to it.
func LookupEntry(root Entry, dn grammars.DN) (result Entry, matchedDN grammars.DN) {
	result, finalDepth := lookupEntry(root, dn, 0)
	return result, matchedDN[len(dn)-finalDepth:]
}

func lookupEntry(entry Entry, dn grammars.DN, depth int) (result Entry, finalDepth int) {
	if len(dn) == depth {
		return entry, depth
	}
	if subentry := entry.GetSubordinate(dn[len(dn)-1-depth]); subentry != nil {
		return lookupEntry(subentry, dn, depth+1)
	}
	return nil, depth
}

// SchemaMetadata contains attributes shared by [ObjectClass], [Attribute], [Syntax], [EqualityMatchingRule] etc.
type SchemaMetadata struct {
	OID         ldapproto.OID
	Descriptor  string // "NAME" in schema
	Description string // "DESC" in schema
}
