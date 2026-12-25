// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapschema

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/ldapproto"
)

// EqualityMatchingRule holds an equality matching rule definition [RFC 4512, section 4.1.3] and implementation.
type EqualityMatchingRule struct {
	SchemaMetadata

	Evaluate func(string, string) Option[bool] // an Undefined result is encoded as None
}

// OrderingMatchingRule holds an ordering matching rule definition [RFC 4512, section 4.1.3] and implementation.
type OrderingMatchingRule struct {
	SchemaMetadata

	Evaluate func(string, string) Option[bool] // an Undefined result is encoded as None
}

// SubstringMatchingRule holds a substring matching rule definition [RFC 4512, section 4.1.3] and implementation.
type SubstringMatchingRule struct {
	SchemaMetadata

	Evaluate func(string, []ber.ChoiceOf[ldapproto.Substring]) Option[bool] // an Undefined result is encoded as None
}
