// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import "github.com/majewsky/portunus/internal/ldapproto"

// ConnectionState holds state that is scoped to a connection and can be mutated while handling a request.
type ConnectionState struct {
	// If set, the connection layer shall terminate the connection after sending out any outstanding responses.
	Close bool
}

// HandleRequest is the main entrypoint into this package.
// It validates incoming messages and dispatches into the handlers for different types of requests.
func HandleRequest(req ldapproto.Message, state *ConnectionState) []ldapproto.Message {
	return nil // TODO
}
