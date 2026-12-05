// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package ldapproto

const (
	OIDControlDoNotUseCopy             OID = "1.3.6.1.1.22"           // [RFC 6171]
	OIDExtensionNoticeOfDisconnection  OID = "1.3.6.1.4.1.1466.20036" // [RFC 4511, section 4.4.1]
	OIDFeatureAbsoluteFilters          OID = "1.3.6.1.4.1.4203.1.5.3" // [RFC 4526]
	OIDFeatureAllOperationalAttributes OID = "1.3.6.1.4.1.4203.1.5.1" // [RFC 3673]
)
