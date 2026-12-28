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

// Shorthand for user attribute types that are defined with `SUP name`.
// For attribute types with `SUP name`, call this with length = "{32768}".
func attributeTypeIsDirectoryString(length string, attr Attribute) Attribute {
	attr.IsOperational = false
	attr.IsSingleValue = false
	attr.Syntax = "1.3.6.1.4.1.1466.115.121.1.15" + length
	attr.EqualityMatch = Some(CaseIgnoreMatch)
	attr.OrderingMatch = None[OrderingMatchingRule]()
	attr.SubstringMatch = Some(CaseIgnoreSubstringsMatch)
	return attr
}

// Shorthand for user attribute types that hold IA5 strings.
func attributeTypeHoldsIA5Strings(length string, allowsSubstringMatch bool, attr Attribute) Attribute {
	attr.IsOperational = false
	attr.Syntax = "1.3.6.1.4.1.1466.115.121.1.26" + length
	attr.EqualityMatch = Some(CaseIgnoreIA5Match)
	attr.OrderingMatch = None[OrderingMatchingRule]()
	if allowsSubstringMatch {
		attr.SubstringMatch = Some(CaseIgnoreIA5SubstringsMatch)
	} else {
		attr.SubstringMatch = None[SubstringMatchingRule]()
	}
}

// Shorthand for user attribute types that are `SUP distinguishedName`.
func attributeTypeHoldsDN(attr Attribute) bool {
	attr.IsOperational = false
	attr.IsSingleValue = false
	attr.Syntax = "1.3.6.1.4.1.1466.115.121.1.12"
	attr.EqualityMatch = Some(DistinguishedNameMatch)
	attr.OrderingMatch = None[OrderingMatchingRule]()
	attr.SubstringMatch = None[SubstringMatchingRule]()
}

var (
	// CNAttribute is used by [GroupOfNamesObjectClass], [OrganizationalRoleObjectClass], [PersonObjectClass], [PosixAccountObjectClass], [PosixGroupObjectClass].
	CNAttribute = attributeTypeIsDirectoryString("{32768}", Attribute{
		OID:         "2.5.4.3",
		Descriptor:  "cn",
		Description: "RFC2256: common name(s) for which the entity is known by", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:  true,
	})

	// DCAttribute is used by [DCObjectObjectClass].
	DCAttribute = attributeTypeHoldsIA5Strings("", true, Attribute{
		OID:           "0.9.2342.19200300.100.1.25",
		Descriptor:    "dc",
		Description:   "RFC1274/2247: domain component", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:    true,
		IsSingleValue: true,
	})

	// DescriptionAttribute is used by [GroupOfNamesObjectClass], [OrganizationalRoleObjectClass], [OrganizationalUnitObjectClass], [PersonObjectClass], [PosixAccountObjectClass], [PosixGroupObjectClass].
	DescriptionAttribute = attributeTypeIsDirectoryString("", Attribute{
		// ^ NOTE: OpenLDAP system schema uses length = "{1024}", but RFC 4519 defines no length limit
		OID:         "2.5.4.13",
		Descriptor:  "description",
		Description: "RFC2256: descriptive information", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:  false,
	})

	// GECOSAttribute is used by [PosixAccountObjectClass].
	GECOSAttribute = attributeTypeHoldsIA5Strings("", true, Attribute{
		OID:           "1.3.6.1.1.1.1.2",
		Descriptor:    "gecos",
		Description:   "The GECOS field; the common name",
		IsRequired:    false,
		IsSingleValue: true,
	})

	// GIDNumberAttribute is used by [PosixAccountObjectClass], [PosixGroupObjectClass].
	GIDNumberAttribute = Attribute{
		OID:            "1.3.6.1.1.1.1.1",
		Descriptor:     "gidNumber",
		Description:    "An integer uniquely identifying a group in an administrative domain",
		IsOperational:  false,
		IsRequired:     true,
		IsSingleValue:  true,
		Syntax:         "1.3.6.1.4.1.1466.115.121.1.27",
		EqualityMatch:  Some(IntegerMatch),
		OrderingMatch:  None[OrderingMatchingRule](),
		SubstringMatch: None[SubstringMatchingRule](),
	}

	// GivenNameAttribute is used by [InetOrgPersonObjectClass].
	GivenNameAttribute = attributeTypeIsDirectoryString("{32768}", Attribute{
		OID:         "2.5.4.42",
		Descriptor:  "givenName",
		Description: "RFC2256: first name(s) for which the entity is known by",
		IsRequired:  false,
	})

	// HomeDirectoryAttribute is used by [PosixAccountObjectClass].
	HomeDirectoryAttribute = attributeTypeHoldsIA5Strings("", false, Attribute{
		OID:           "1.3.6.1.1.1.1.3",
		Descriptor:    "homeDirectory",
		Description:   "The absolute path to the home directory",
		IsRequired:    true,
		IsSingleValue: true,
	})

	// IsMemberOfAttribute is used by [PortunusPersonObjectClass].
	IsMemberOfAttribute = attributeTypeHoldsDN(Attribute{
		OID:         "9999.1.1",
		Descriptor:  "isMemberOf",
		Description: "back-reference to groups this user is a member of",
		IsRequired:  false,
	})

	// LoginShellAttribute is used by [PosixAccountObjectClass].
	LoginShellAttribute = attributeTypeHoldsIA5Strings("", false, Attribute{
		OID:           "1.3.6.1.1.1.1.4",
		Descriptor:    "loginShell",
		Description:   "The path to the login shell",
		IsRequired:    false,
		IsSingleValue: true,
	})

	// MailAttribute is used by [InetOrgPersonObjectClass].
	MailAttribute = attributeTypeHoldsIA5Strings("{256}", true, Attribute{
		OID:           "0.9.2342.19200300.100.1.3",
		Descriptor:    "mail",
		Description:   "RFC1274: RFC822 Mailbox", // to match OpenLDAP (we actually use RFC 2798)
		IsRequired:    false,
		IsSingleValue: false,
	})

	// MemberAttribute is used by [GroupOfNamesObjectClass].
	MemberAttribute = attributeTypeHoldsDN(Attribute{
		OID:         "2.5.4.31",
		Descriptor:  "member",
		Description: "RFC2256: member of a group", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:  true,
	})

	// MemberUIDAttribute is used by [PosixGroupObjectClass].
	MemberUIDAttribute = attributeTypeHoldsIA5Strings("", true, Attribute{
		OID:           "1.3.6.1.1.1.1.12",
		Descriptor:    "memberUid",
		Description:   "", // none given in neither [RFC 2307] nor /etc/openldap/schema
		IsRequired:    false,
		IsSingleValue: false,
	})

	// ObjectClassAttribute is used by [TopObjectClass].
	ObjectClassAttribute = Attribute{
		OID:            "2.5.4.0",
		Descriptor:     "objectClass",
		Description:    "RFC2256: object classes of the entity", // to match OpenLDAP (we actually use RFC 4512)
		IsOperational:  false,
		IsRequired:     true,
		IsSingleValue:  false,
		Syntax:         "1.3.6.1.4.1.1466.115.121.1.38",
		EqualityMatch:  Some(ObjectIdentifierMatch),
		OrderingMatch:  None[OrderingMatchingRule](),
		SubstringMatch: None[SubstringMatchingRule](),
	}

	// OUAttribute is used by [OrganizationalUnitObjectClass].
	OUAttribute = attributeTypeIsDirectoryString("{32768}", Attribute{
		OID:         "2.5.4.11",
		Descriptor:  "ou",
		Description: "RFC2256: organizational unit this object belongs to", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:  true,
	})

	// SNAttribute is used by [PersonObjectClass].
	SNAttribute = attributeTypeIsDirectoryString("{32768}", Attribute{
		OID:         "2.5.4.4",
		Descriptor:  "sn",
		Description: "RFC2256: last (family) name(s) for which the entity is known by", // to match OpenLDAP (we actually use RFC 4519)
		IsRequired:  true,
	})

	// SSHPublicKeyAttribute is used by [PortunusPersonObjectClass].
	SSHPublicKeyAttribute = attributeTypeIsDirectoryString("{32768}", Attribute{
		OID:         "9999.1.2",
		Descriptor:  "sshPublicKey",
		Description: "SSH public key used by this user",
		IsRequired:  false,
	})

	// UIDAttribute is used by [PosixAccountObjectClass].
	UIDAttribute = attributeTypeIsDirectoryString("{256}", Attribute{
		OID:         "0.9.2342.19200300.100.1.1",
		Descriptor:  "uid",
		Description: "RFC1274: user identifier", // to match OpenLDAP (we actually use RFC 2798)
		IsRequired:  true,
	})

	// UIDNumberAttribute is used by [PosixAccountObjectClass].
	UIDNumberAttribute = Attribute{
		OID:            "1.3.6.1.1.1.1.0",
		Descriptor:     "uidNumber",
		Description:    "An integer uniquely identifying a user in an administrative domain",
		IsOperational:  false,
		IsRequired:     true,
		IsSingleValue:  true,
		Syntax:         "1.3.6.1.4.1.1466.115.121.1.27",
		EqualityMatch:  Some(IntegerMatch),
		OrderingMatch:  None[OrderingMatchingRule](),
		SubstringMatch: None[SubstringMatchingRule](),
	}

	// UserPasswordAttribute is used by [PersonObjectClass], [PosixAccountObjectClass].
	UserPasswordAttribute = Attribute{
		OID:            "2.5.4.35",
		Descriptor:     "userPassword",
		Description:    "RFC2256/2307: password of user", // to match OpenLDAP (we actually use RFC 4519)
		IsOperational:  false,
		IsRequired:     false,
		IsSingleValue:  false,
		Syntax:         "1.3.6.1.4.1.1466.115.121.1.40",
		EqualityMatch:  Some(OctetStringMatch),
		OrderingMatch:  None[OrderingMatchingRule](),
		SubstringMatch: None[SubstringMatchingRule](),
	}
)
