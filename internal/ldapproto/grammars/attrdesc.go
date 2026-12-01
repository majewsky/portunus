// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package grammars

import (
	"cmp"
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/majewsky/portunus/internal/ldapproto"
)

// AttributeDescription is a structured representation for an attribute description [RFC 4512, section 2.5].
// It appears in its encoded form, [ldapproto.AttributeDescription], in several LDAP messages.
type AttributeDescription struct {
	// Exactly one of the following must be non-empty, based on whether the
	// attribute type was given as a descriptor or numeric OID.
	Descriptor string
	OID        ldapproto.OID

	Options []string
}

// String returns the string representation of a [AttributeDescription].
func (ad AttributeDescription) String() ldapproto.AttributeDescription {
	// both numeric OIDs and descriptors serialize without modification
	base := cmp.Or(ad.Descriptor, string(ad.OID))
	if len(ad.Options) == 0 {
		return ldapproto.AttributeDescription(base)
	}
	var b strings.Builder
	b.WriteString(base)

	for _, option := range ad.Options {
		b.WriteByte(';')
		b.WriteString(option)
	}
	return ldapproto.AttributeDescription(b.String())
}

// ParseAttributeDescription parses the string representation of an [AttributeDescription].
func ParseAttributeDescription(input ldapproto.AttributeDescription) (AttributeDescription, error) {
	return requireUTF8(input, parseAttributeDescription)
}

func parseAttributeDescription(input string) (result AttributeDescription, err error) {
	if input == "" {
		return AttributeDescription{}, fmt.Errorf("at %q: missing <attributedescription>", input)
	}

	r, _ := utf8.DecodeRuneInString(input)
	var remainder string
	if isDigitChar(r) {
		result.OID, remainder, err = parseNumericOID(input)
	} else {
		result.Descriptor, remainder, err = parseDescriptor(input)
	}
	if err != nil {
		return
	}

	prevProduction := "<attributetype>"
	for remainder != "" {
		remainder, err = consumeSeparator(remainder, prevProduction, ";")
		if err != nil {
			return
		}
		var option string
		option, remainder, err = parseOption(remainder)
		if err != nil {
			return
		}
		result.Options = append(result.Options, option)
	}

	return
}

func parseOption(input string) (parsed ldapproto.String, remainder string, _ error) {
	if input == "" {
		return "", "", fmt.Errorf("at %q: missing <option> after %q in <attributedescription>", input, ';')
	}
	var accepted int
LOOP:
	for accepted < len(input) {
		r, size := utf8.DecodeRuneInString(input[accepted:])
		switch {
		case isAlphaChar(r) || isDigitChar(r) || r == '-':
			accepted += size
		case accepted == 0:
			return "", "", fmt.Errorf("at %q: <option> in <attributedescription> starts with forbidden character %q", input, r)
		default:
			break LOOP
		}
	}
	return input[0:accepted], input[accepted:], nil
}
