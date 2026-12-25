// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapschema

// Syntax holds an LDAP syntax definition [RFC 4512, section 4.1.5] and implementation.
type Syntax struct {
	SchemaMetadata

	Check func(string) bool
}
