// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

// Package ldapschema contains declarations for the Directory Information Tree (DIT) according to [RFC 4512],
// including user attributes and object classes [RFC 4519] as well as syntaxes and matching rules [RFC 4517].
package ldapschema

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/ldapproto/grammars"
)

// Entry is the generic interface for different types of entries in the DIT.
type Entry interface {
	GetRelativeDN() grammars.RelativeDN
	GetSubordinate(rdn grammars.RelativeDN) Option[Entry]
	AllSubordinates() []Entry
}
