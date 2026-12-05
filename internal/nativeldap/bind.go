// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import "github.com/majewsky/portunus/internal/ldapproto"

func handleBindRequest(req ldapproto.BindRequest, state *ConnectionState, ctl Controls) ldapproto.BindResponse {
	if result, ok := ctl.Err.Unpack(); ok {
		return ldapproto.BindResponse{Result: result}
	}

	return ldapproto.BindResponse{Result: ldapproto.ResultCodeOther.With("TODO: not implemented")}
}
