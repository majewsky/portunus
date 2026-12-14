// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/ber"
	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto"
)

// ConnectionState holds state that is scoped to a connection and can be mutated while handling a request.
type ConnectionState struct {
	// static fields
	Nexus core.Nexus

	// If set, the client is authenticated as a non-anonymous user.
	Auth Option[AuthenticationState]

	// If set, the connection layer shall terminate the connection after sending out any outstanding responses.
	Close bool
}

// AuthenticationState describes a non-anonymous connection authstate.
// It appears in type [ConnectionState].
type AuthenticationState struct {
	LoginName   string
	CanReadSelf bool
	CanReadAll  bool
}

// HandleRequest is the main entrypoint into this package.
// It validates incoming messages and dispatches into the handlers for different types of requests.
func HandleRequest(req ldapproto.Message, state *ConnectionState) []ldapproto.Message {
	if req.MessageID == 0 {
		// [RFC 4511, section 4.1.1.1]
		return noticeOfDisconnection(state, ldapproto.ResultCodeProtocolError.With("message ID may not be 0"))
	}

	ctl := validateControls(req.Controls)
	switch op := req.Operation.(type) {
	case ldapproto.BindRequest:
		return []ldapproto.Message{{
			MessageID: req.MessageID,
			Operation: handleBindRequest(op, state, ctl),
		}}
	case ldapproto.UnbindRequest:
		// do not send a response, just close the connection [RFC 4511, section 4.3]
		state.Close = true
		return nil
	case ldapproto.SearchRequest:
		entries, done := handleSearchRequest(op, *state, ctl)
		responses := make([]ldapproto.Message, len(entries)+1)
		for idx, op := range entries {
			responses[idx] = ldapproto.Message{MessageID: req.MessageID, Operation: op}
		}
		responses[len(entries)] = ldapproto.Message{MessageID: req.MessageID, Operation: done}
		return responses
	case ldapproto.CompareRequest:
		return oneResponseFor(req, handleCompareRequest(op, *state, ctl))
	case ldapproto.AbandonRequest:
		// Portunus ignores AbandonRequest since all requests are handled immediately,
		// before proceeding with the next request; thus an AbandonRequest can never arrive in time
		return nil
	case ldapproto.ModifyRequest:
		return oneResponseFor(req, ldapproto.ModifyResponse(forbidden()))
	case ldapproto.AddRequest:
		return oneResponseFor(req, ldapproto.AddResponse(forbidden()))
	case ldapproto.DeleteRequest:
		return oneResponseFor(req, ldapproto.DeleteResponse(forbidden()))
	case ldapproto.ModifyDNRequest:
		return oneResponseFor(req, ldapproto.ModifyDNResponse(forbidden()))
	case ldapproto.ExtendedRequest:
		return oneResponseFor(req, ldapproto.ExtendedResponse{
			// this error code required by [RFC 4511, section 4.12]
			Result: ldapproto.ResultCodeProtocolError.With("extended operation %q is not supported", op.RequestName),
		})
	default:
		return noticeOfDisconnection(state, ldapproto.ResultCodeOperationsError.With("%T is not a supported request type", op))
	}
}

func oneResponseFor(req ldapproto.Message, op ber.ChoiceOf[ldapproto.Operation]) []ldapproto.Message {
	return []ldapproto.Message{{
		MessageID: req.MessageID,
		Operation: op,
	}}
}

func forbidden[T ldapproto.Result]() ldapproto.Result {
	return ldapproto.ResultCodeInsufficientAccessRights.With("forbidden")
}

// Constructs a Notice Of Disconnection [RFC 4511, section 4.4.1].
// This also forces state.Close to true to ensure that the connection layer produces the right behavior.
func noticeOfDisconnection(state *ConnectionState, reason ldapproto.Result) []ldapproto.Message {
	state.Close = true
	return []ldapproto.Message{{
		MessageID: 0,
		Operation: ldapproto.ExtendedResponse{
			Result:       reason,
			ResponseName: ldapproto.OIDExtensionNoticeOfDisconnection,
		},
	}}
}

// Controls indicates which of the controls supported by Portunus were set in an [ldapproto.Message].
type Controls struct {
	DoNotUseCopy bool // RFC 6171: Don't Use Copy

	// Control validation cannot return immediately in case of an error.
	// We need to return the response type that is appropriate for the respective request,
	// or otherwise stay silent [RFC 4511, section 4.1.11].
	//
	// Therefore, validateControls() holds on to any validation errors in this field,
	// and the request handler that we dispatch to must generate the appropriate response type.
	Err Option[ldapproto.Result]
}

func validateControls(controls []ldapproto.Control) Controls {
	var ctl Controls
	for _, c := range controls {
		switch c.ControlType {
		case ldapproto.OIDControlDoNotUseCopy:
			ctl.DoNotUseCopy = true
		default:
			if c.Criticality {
				const code = ldapproto.ResultCodeUnavailableCriticalExtension
				return Controls{Err: Some(code.With("control %q is not supported", c.ControlType))}
			}
		}
	}
	return ctl
}
