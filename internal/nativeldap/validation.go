// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	"fmt"

	"github.com/majewsky/portunus/internal/ldapproto"
)

func validateSearchScope(s ldapproto.SearchScope) error {
	// TODO: render Response instead
	switch s {
	case ldapproto.SearchScopeBaseObject, ldapproto.SearchScopeSingleLevel, ldapproto.SearchScopeWholeSubtree:
		return nil
	default:
		return fmt.Errorf("unacceptable value for SearchScope: %d", s)
	}
}

func validateDerefAliasesStrategy(s ldapproto.DerefAliasesStrategy) error {
	// TODO: render Response instead
	switch s {
	case ldapproto.NeverDerefAliases, ldapproto.DerefAliasesInSearching, ldapproto.DerefAliasesFindingBaseObject, ldapproto.DerefAliasesAlways:
		return nil
	default:
		return fmt.Errorf("unacceptable value for DerefAliasesStrategy: %d", s)
	}
}
