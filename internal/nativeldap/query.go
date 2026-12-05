// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	"github.com/majewsky/portunus/internal/ldapproto"
)

func handleSearchRequest(req ldapproto.SearchRequest, state ConnectionState, ctl Controls) (entries []ldapproto.SearchResultEntry, done ldapproto.SearchResultDone) {
	if result, ok := ctl.Err.Unpack(); ok {
		return nil, ldapproto.SearchResultDone(result)
	}

	return nil, ldapproto.SearchResultDone(ldapproto.ResultCodeOther.With("TODO: not implemented"))
}

func handleCompareRequest(req ldapproto.CompareRequest, state ConnectionState, ctl Controls) ldapproto.CompareResponse {
	if result, ok := ctl.Err.Unpack(); ok {
		return ldapproto.CompareResponse(result)
	}

	return ldapproto.CompareResponse(ldapproto.ResultCodeOther.With("TODO: not implemented"))
}
