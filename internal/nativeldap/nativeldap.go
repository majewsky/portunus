// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/ldapproto"
)

// HandleRequest is the main entrypoint into this package.
// It validates incoming messages and dispatches into the handlers for different types of requests.
//
// As an exception, UnbindRequest operations must be recognized at the caller level
// and lead to immediate termination of the client connection [RFC 4511, section 4.3].
func HandleRequest(req ldapproto.Message) Response {
	if req.MessageID == 0 {
		// [RFC 4511, section 4.1.1.1]
		return NoticeOfDisconnection(
			ldapproto.ResultCodeProtocolError.With("message ID may not be 0"),
		)
	}

	ctl := validateControls(req.Controls)
	switch op := req.Operation.(type) {
	case ldapproto.BindRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: handleBindRequest(op, ctl),
			},
		}
	case ldapproto.UnbindRequest:
		panic("UnbindRequest should have been handled by the caller")
	case ldapproto.SearchRequest:
		ops := handleSearchRequest(op, ctl)
		resp := make(Response, len(ops))
		for idx, op := range ops {
			resp[idx] = ldapproto.Message{MessageID: req.MessageID, Operation: op}
		}
		return resp
	case ldapproto.CompareRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: handleCompareRequest(op, ctl),
			},
		}
	case ldapproto.AbandonRequest:
		// Portunus ignores AbandonRequest since all requests are handled immediately,
		// before proceeding with the next request; thus an AbandonRequest can never arrive in time
		return Response{}
	case ldapproto.ModifyRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: ldapproto.ModifyResponse(forbidden()),
			},
		}
	case ldapproto.AddRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: ldapproto.AddResponse(forbidden()),
			},
		}
	case ldapproto.DeleteRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: ldapproto.DeleteResponse(forbidden()),
			},
		}
	case ldapproto.ModifyDNRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: ldapproto.ModifyDNResponse(forbidden()),
			},
		}
	case ldapproto.ExtendedRequest:
		return Response{
			ldapproto.Message{
				MessageID: req.MessageID,
				Operation: ldapproto.ExtendedResponse{
					// this error code required by [RFC 4511, section 4.12]
					Result: ldapproto.ResultCodeProtocolError.With("extended operation %q is not supported", op.RequestName),
				},
			},
		}
	default:
		return NoticeOfDisconnection(ldapproto.ResultCodeOperationsError.With("%T is not a supported request type", op))
	}
}

func forbidden[T ldapproto.Result]() ldapproto.Result {
	return ldapproto.ResultCodeInsufficientAccessRights.With("forbidden")
}

// Controls indicates which of the controls supported by Portunus were set in an [ldapproto.Message].
type Controls struct {
	DoNotUseCopy bool // RFC 6171: Don't Use Copy

	// Control validation cannot return immediately in case of an error.
	// We need to return the response type that is appropriate for the respective request,
	// or otherwise stay silent [RFC 4511, section 4.1.11].
	//
	// Therefore, validateControls() holds on to any validation errors in this field,
	// and the request handler that we dispatch to is responsible for generating
	// the appropriate response type.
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
