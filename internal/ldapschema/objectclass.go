// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapschema

// ObjectClass holds the parts of an object class definition that Portunus cares about.
type ObjectClass struct {
	SchemaMetadata

	Kind Kind
	// NOTE: This should be Option[ObjectClass], but that would create an unsizable recursive type.
	// Superclass == nil will only hold for Top.
	Superclass *ObjectClass
	Attributes []Attribute
}

// Kind is an enum for the kind of [ObjectClass]. [RFC 4512, section 4.1.1]
type Kind int

const (
	// AbstractKind is the "ABSTRACT" kind.
	AbstractKind Kind = iota
	// StructuralKind is the "STRUCTURAL" kind.
	StructuralKind
	// AuxiliaryKind is the 'AUXILIARY" kind.
	AuxiliaryKind
)

var (
	// DCObjectObjectClass is the object class "dcObject". [RFC 4519, section 3.3]
	DCObjectObjectClass = ObjectClass{
		OID:         "1.3.6.1.4.1.1466.344",
		Descriptor:  "dcObject",
		Description: "RFC2247: domain component object", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        AuxiliaryKind,
		Superclass:  &TopObjectClass,
		Attributes:  []Attribute{DCAttribute},
	}

	// GroupOfNamesObjectClass is the object class "groupOfNames". [RFC 4519, section 3.5]
	GroupOfNamesObjectClass = ObjectClass{
		OID:         "2.5.6.9",
		Descriptor:  "groupOfNames",
		Description: "RFC2256: a group of names (DNs)", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        StructuralKind,
		Superclass:  &TopObjectClass,
		// MAY attributes that we ignore: businessCategory, seeAlso, owner, ou, o
		Attributes: []Attribute{
			MemberAttribute,
			CNAttribute,
			DescriptionAttribute,
		},
	}

	// InetOrgPersonObjectClass is the object class "inetOrgPerson". [RFC 2798, section 3]
	InetOrgPersonObjectClass = ObjectClass{
		OID:         "2.16.840.1.113730.3.2.2",
		Descriptor:  "inetOrgPerson",
		Description: "RFC2798: Internet Organizational Person",
		Kind:        StructuralKind,
		Superclass:  &OrganizationalPersonObjectClass,
		// MAY attributes that we ignore: audio, businessCategory, carLicense, departmentNumber, displayName, employeeNumber, employeeType, homePhone, homePostalAddress, initials, jpegPhoto, labeledURI, manager, mobile, o, pager, photo, roomNumber, secretary, uid, userCertificate, x500uniqueIdentifier, preferredLanguage, userSMIMECertificate, userPKCS12
		Attributes: []Attribute{GivenNameAttribute, MailAttribute},
	}

	// OrganizationalPersonObjectClass is the object class "organizationalPerson". [RFC 4519, section 3.9]
	OrganizationalPersonObjectClass = ObjectClass{
		OID:         "2.5.6.7",
		Descriptor:  "organizationalPerson",
		Description: "RFC2256: an organizational person", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        StructuralKind,
		Superclass:  &PersonObjectClass,
		// MAY attributes that we ignore: title, x121Address, registeredAddress, destinationIndicator, preferredDeliveryMethod, telexNumber, teletexTerminalIdentifier, telephoneNumber, internationalISDNNumber, facsimileTelephoneNumber, street, postOfficeBox, postalCode, postalAddress, physicalDeliveryOfficeName, ou, st, l
		Attributes: nil,
	}

	// OrganizationalRoleObjectClass is the object class "organizationalRole". [RFC 4519, section 3.10]
	OrganizationalRoleObjectClass = ObjectClass{
		OID:         "2.5.6.8",
		Descriptor:  "organizationalRole",
		Description: "RFC2256: an organizational role", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        StructuralKind,
		Superclass:  &TopObjectClass,
		// MAY attributes that we ignore: x121Address, registeredAddress, destinationIndicator, preferredDeliveryMethod, telexNumber, teletexTerminalIdentifier, telephoneNumber, internationalISDNNumber, facsimileTelephoneNumber, seeAlso, roleOccupant, preferredDeliveryMethod, street, postOfficeBox, postalCode, postalAddress, physicalDeliveryOfficeName, ou, st, l
		Attributes: []Attribute{CNAttribute, DescriptionAttribute},
	}

	// OrganizationalUnitObjectClass is the object class "organizationalUnit". [RFC 4519, section 2.5.6.5]
	OrganizationalUnitObjectClass = ObjectClass{
		OID:         "2.5.6.5",
		Descriptor:  "organizationalUnit",
		Description: "RFC2256: an organizational unit", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        StructuralKind,
		Superclass:  &TopObjectClass,
		// MAY attributes that we ignore: businessCategory, destinationIndicator, facsimileTelephoneNumber, internationalISDNNumber, l, physicalDeliveryOfficeName, postalAddress, postalCode, postOfficeBox, preferredDeliveryMethod, registeredAddress, searchGuide, seeAlso, st, street, telephoneNumber, teletexTerminalIdentifier, telexNumber, userPassword, x121Address
		Attributes: []Attribute{OUAttribute, DescriptionAttribute},
	}

	// PersonObjectClass is the object class "person". [RFC 4519, section 3.12]
	PersonObjectClass = ObjectClass{
		OID:         "2.5.6.6",
		Descriptor:  "person",
		Description: "RFC2256: a person", // to match OpenLDAP (we actually use RFC 4519)
		Kind:        StructuralKind,
		Superclass:  &TopObjectClass,
		// MAY attributes that we ignore: telephoneNumber, seeAlso
		Attributes: []Attribute{SNAttribute, CNAttribute, UserPasswordAttribute, DescriptionAttribute},
	}

	// PortunusPersonObjectClass is the object class "portunusPerson".
	PortunusPersonObjectClass = ObjectClass{
		OID:         "9999.2.1", // NOTE: dummy OID (not registered)
		Descriptor:  "portunusPerson",
		Description: "addon to objectClass person that adds Portunus-specific attributes",
		Kind:        AuxiliaryKind,
		Superclass:  &TopObjectClass,
		Attributes:  []Attribute{IsMemberOfAttribute, SSHPublicKeyAttribute},
	}

	// PosixAccountObjectClass is the object class "posixAccount". [RFC 2307]
	PosixAccountObjectClass = ObjectClass{
		OID:         "1.3.6.1.1.1.2.0",
		Descriptor:  "posixAccount",
		Description: "Abstraction of an account with POSIX attributes",
		Kind:        AuxiliaryKind,
		Superclass:  &TopObjectClass,
		Attributes: []Attribute{
			CNAttribute,
			UIDAttribute,
			UIDNumberAttribute,
			GIDNumberAttribute,
			HomeDirectoryAttribute,
			UserPasswordAttribute,
			LoginShellAttribute,
			GECOSAttribute,
			DescriptionAttribute,
		},
	}

	// PosixGroupObjectClass is the object class "posixGroup". [RFC 2307]
	PosixGroupObjectClass = ObjectClass{
		OID:         "1.3.6.1.1.1.2.2",
		Descriptor:  "posixGroup",
		Description: "Abstraction of a group of accounts",
		Kind:        StructuralKind,
		Superclass:  &TopObjectClass,
		// MAY attributes that we ignore: userPassword
		Attributes: []Attribute{
			CNAttribute,
			GIDNumberAttribute,
			MemberUIDAttribute,
			DescriptionAttribute,
		},
	}

	// TopObjectClass is the object class "top". [RFC 4512, section 2.4.1]
	TopObjectClass = ObjectClass{
		OID:         "2.5.6.0",
		Descriptor:  "top",
		Description: "RFC2256: top of the superclass chain", // to match OpenLDAP (we actually use RFC 4512)
		Kind:        AbstractKind,
		Superclass:  nil,
		Attributes: []Attribute{
			ObjectClassAttribute,
		},
	}
)
