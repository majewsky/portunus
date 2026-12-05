// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/ldapproto"
)

// Error is the error type used throughout this package.
// TODO: needed?
type Error = Option[Response]

// Response holds zero, one or multiple messages that were generated
// in response to a request received from a client.
// TODO: needed?
type Response []ldapproto.Message

// NoticeOfDisconnection constructs a [Response] containing a Notice Of Disconnection [RFC 4511, section 4.4.1].
// After a response of this kind has been sent by the connection handling layer, the connection will be closed.
func NoticeOfDisconnection(reason ldapproto.Result) Response {
	return Response{
		ldapproto.Message{
			MessageID: 0,
			Operation: ldapproto.ExtendedResponse{
				Result:       reason,
				ResponseName: ldapproto.OIDExtensionNoticeOfDisconnection,
			},
		},
	}
}

// HasNoticeOfDisconnection returns whether this response contains a [NoticeOfDisconnection].
func (r Response) HasNoticeOfDisconnection() bool {
	for _, msg := range r {
		if eresp, ok := msg.Operation.(ldapproto.ExtendedResponse); ok {
			if eresp.ResponseName == ldapproto.OIDExtensionNoticeOfDisconnection {
				return true
			}
		}
	}
	return false
}
