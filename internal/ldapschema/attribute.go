// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapschema

import (
	. "go.xyrillian.de/gg/option"
)

// Attribute holds the parts of an attribute type definition [RFC 4512, section 4.1.2] that are relevant to Portunus.
type Attribute struct {
	SchemaMetadata

	IsOperational bool // true for operational attributes, false for user attributes ("USAGE directoryOperation" vs "USAGE userApplications")
	IsRequired    bool // true for required attributes, false for allowed attributes ("MUST" vs. "MAY" in object class schema)
	IsSingleValue bool // if true, entries may not have multiple values for this attribute ("SINGLE-VALUE")

	Syntax         Syntax
	EqualityMatch  Option[EqualityMatchingRule]  // if None, attribute values are compared with strict string matching, and may not be used in AVAs [RFC 4512, section 2.5.1]
	OrderingMatch  Option[OrderingMatchingRule]  // if None, GreaterOrEqualFilter and LessOrEqualFilter evaluate to None (Undefined)
	SubstringMatch Option[SubstringMatchingRule] // if None, SubstringFilter evaluates to None (Undefined)
}
