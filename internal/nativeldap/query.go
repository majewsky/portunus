// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/ldapproto"
)

func handleSearchRequest(req ldapproto.SearchRequest, ctl Controls) []ber.ChoiceOf[ldapproto.Operation] {
	if result, ok := ctl.Err.Unpack(); ok {
		return []ber.ChoiceOf[ldapproto.Operation]{ldapproto.SearchResultDone(result)}
	}
	panic("TODO")
}

func handleCompareRequest(req ldapproto.CompareRequest, ctl Controls) ldapproto.CompareResponse {
	if result, ok := ctl.Err.Unpack(); ok {
		return ldapproto.CompareResponse(result)
	}
	panic("TODO")
}
