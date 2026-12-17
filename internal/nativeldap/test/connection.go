// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package test

import (
	"errors"
	"io"
	"net"
	"testing"

	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/nativeldap"
	"github.com/sapcc/go-bits/must"
	"go.xyrillian.de/gg/assert"
)

// Connection represents a connection to the slapd of this conformance test.
type Connection struct {
	requestCounter int
	state          *nativeldap.ConnectionState
	conn           net.Conn // nil if slapd conformance is not being tested
}

// NewConnection creates a new [Connection].
// It will automatically be closed at the end of the test (put it in t.Run() to close it earlier).
func (s Setup) NewConnection(t *testing.T) Connection {
	t.Helper()
	c := Connection{
		state: &nativeldap.ConnectionState{Nexus: s.Nexus},
	}

	if s.slapdAddress != "" {
		c.conn = must.ReturnT(((&net.Dialer{}).DialContext(t.Context(), "tcp", s.slapdAddress)))(t)
		t.Cleanup(func() {
			must.SucceedT(t, c.conn.Close())
		})
	}

	return c
}

// Query prepares to send a request on this test connection.
// It will actually be sent once a method is called on the resulting [Request].
func (c *Connection) Query(operation ber.ChoiceOf[ldapproto.Operation], controls ...ldapproto.Control) Request {
	c.requestCounter++
	return Request{c, ldapproto.Message{
		MessageID: c.requestCounter,
		Operation: operation,
		Controls:  controls,
	}}
}

// Request is a prepared test request.
// It is returned by [Connection.Query].
type Request struct {
	conn *Connection
	msg  ldapproto.Message
}

// Expect sends the request to nativeldap and asserts whether the response is identical to the provided arguments.
// For each operation, one response must be sent with exactly this operation and a MessageID matching the request.
//
// If a slapd instance is running in this test, the request is also sent to slapd,
// and the test fails unless slapd responds in a (reasonably) identical manner.
func (r Request) Expect(t *testing.T, operations ...ber.ChoiceOf[ldapproto.Operation]) {
	t.Helper()
	r.expect(t, false, operations...)
}

// ExpectClosed is like Expect, but also asserts that the server(s) close the connection after responding.
func (r Request) ExpectClosed(t *testing.T, operations ...ber.ChoiceOf[ldapproto.Operation]) {
	t.Helper()
	r.expect(t, true, operations...)
}

func (r Request) expect(t *testing.T, expectClose bool, operations ...ber.ChoiceOf[ldapproto.Operation]) {
	t.Helper()

	// we will (mostly) only do one assert.Equal() in this function, because if we do multiple calls,
	// it may be unclear in the output which particular assert.Equal() call failed
	type comparables struct {
		ConnectionClosed bool
		NativeResponses  []ldapproto.Message
		SlapdResponses   []ldapproto.Message
	}

	var (
		actual   comparables
		expected comparables
	)
	actual.NativeResponses = nativeldap.HandleRequest(r.msg, r.conn.state)
	actual.ConnectionClosed = r.conn.state.Close
	expected.ConnectionClosed = expectClose
	for _, op := range operations {
		expected.NativeResponses = append(expected.NativeResponses, ldapproto.Message{
			MessageID: r.msg.MessageID,
			Operation: op,
		})
	}

	// if we have a slapd, send the request to it and collect its responses
	if r.conn.conn != nil {
		_ = must.ReturnT(r.conn.conn.Write(must.ReturnT(ber.Marshal(r.msg))(t)))(t)

		// read responses UNLESS we expect a connection close without any responses beforehand (e.g. in repsonse to UnbindRequest),
		// then we cannot attempt another read because it would fail on EOF
		if len(expected.NativeResponses) > 0 || !expectClose {
			var buf [65536]byte
			msgLen := must.ReturnT(r.conn.conn.Read(buf[:]))(t)
			actual.SlapdResponses = must.ReturnT(ber.UnmarshalMany[ldapproto.Message](buf[:msgLen]))(t)

			// create normalized copies of the expected responses to compare the slapd responses to
			expected.SlapdResponses = make([]ldapproto.Message, len(expected.NativeResponses))
			for idx, resp := range expected.NativeResponses {
				if idx < len(actual.SlapdResponses) {
					expected.SlapdResponses[idx] = normalizeResponseAgainst(resp, actual.SlapdResponses[idx])
				} else {
					expected.SlapdResponses[idx] = resp
				}
			}
		}
	}

	assert.Equal(t, actual, expected)

	// if nativeldap wants to close, check that slapd also closed
	if r.conn.state.Close {
		var buf [1]byte
		_, err := r.conn.conn.Read(buf[:])
		if !errors.Is(err, net.ErrClosed) && !errors.Is(err, io.EOF) {
			t.Error("slapd did not close the connection as we expected")
		}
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
