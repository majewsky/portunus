// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package conformance

import (
	"net"
	"testing"

	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/nativeldap"
	"github.com/majewsky/portunus/internal/openldap"
	"github.com/sapcc/go-bits/must"
	"go.xyrillian.de/gg/assert"
)

// Connection represents a connection to the slapd of this conformance test.
type Connection struct {
	requestCounter int
	state          *nativeldap.ConnectionState
	conn           net.Conn
}

// NewConnection creates a new [Connection].
func NewConnection(t *testing.T, nexus core.Nexus, opts openldap.ConfigOptions) Connection {
	t.Helper()
	return Connection{
		state: &nativeldap.ConnectionState{
			Nexus: nexus,
		},
		conn: must.ReturnT(((&net.Dialer{}).DialContext(t.Context(), "tcp", slapdAddress)))(t),
	}
}

// Close closes this connection.
func (c *Connection) Close(t *testing.T) {
	must.SucceedT(t, c.conn.Close())
}

// Query sends a request to both nativeldap and slapd and fails the test unless their responses are (reasonably) identical.
func (c *Connection) Query(t *testing.T, operation ber.ChoiceOf[ldapproto.Operation], controls ...ldapproto.Control) {
	t.Helper()
	c.requestCounter++
	req := ldapproto.Message{
		MessageID: c.requestCounter,
		Operation: operation,
		Controls:  controls,
	}

	nativeResponses := nativeldap.HandleRequest(req, c.state)

	// send request to slapd
	_ = must.ReturnT(c.conn.Write(must.ReturnT(ber.Marshal(req))(t)))(t)

	// check responses from slapd
	var buf [65536]byte
	msgLen := must.ReturnT(c.conn.Read(buf[:]))(t)
	slapdResponses := must.ReturnT(ber.UnmarshalMany[ldapproto.Message](buf[:msgLen]))(t)

	for idx := range max(len(nativeResponses), len(slapdResponses)) {
		if idx >= len(nativeResponses) {
			t.Fatalf("unexpected extra response from slapd: idx = %d, msg = %#v", idx, slapdResponses[idx])
		}
		if idx >= len(slapdResponses) {
			t.Fatalf("unexpected extra response from nativeldap: idx = %d, msg = %#v", idx, nativeResponses[idx])
		}
		normalizedNativeResponse := normalizeResponseAgainst(nativeResponses[idx], slapdResponses[idx])
		assert.Equal(t, normalizedNativeResponse, slapdResponses[idx])
	}

	// if nativeldap wants to close, check that slapd also closed
	if c.state.Close {
		var buf [1]byte
		_, err := c.conn.Read(buf[:])
		assert.ErrEqual(t, err, net.ErrClosed)
	}
}

func normalizeResponseAgainst(lhs, rhs ldapproto.Message) ldapproto.Message {
	switch lop := lhs.Operation.(type) {
	case ldapproto.BindResponse:
		if rop, ok := rhs.Operation.(ldapproto.BindResponse); ok {
			lop.Result = normalizeResultAgainst(lop.Result, rop.Result)
			lhs.Operation = lop
		}
	case ldapproto.SearchResultDone:
	case ldapproto.ModifyResponse:
	case ldapproto.AddResponse:
	case ldapproto.DeleteResponse:
	case ldapproto.ModifyDNResponse:
	case ldapproto.CompareResponse:
	case ldapproto.ExtendedResponse:
	case ldapproto.IntermediateResponse:
	}
	return lhs
}

func normalizeResultAgainst(lhs, rhs ldapproto.Result) ldapproto.Result {
	// a difference in DiagnosticMessage is irrelevant
	if lhs.DiagnosticMessage != "" && rhs.DiagnosticMessage != "" {
		lhs.DiagnosticMessage = rhs.DiagnosticMessage
	}
	return lhs
}
