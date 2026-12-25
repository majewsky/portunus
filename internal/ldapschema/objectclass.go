// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapschema

// ObjectClass holds the parts of an object class definition
type ObjectClass struct {
	SchemaMetadata

	// NOTE: This should be Option[ObjectClass], but that would create an unsizable recursive type.
	// Superclass == nil will only hold for Top.
	Superclass     *ObjectClass
	UserAttributes []Attribute
}
