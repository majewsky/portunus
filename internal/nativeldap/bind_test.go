// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap_test

import (
	"fmt"
	"testing"

	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/nativeldap/test"
)

func TestBinds(t *testing.T) {
	s := test.NewSetup(t, "fixtures/seed.json")
	conn := s.NewConnection(t)

	// helpers
	userDN := func(loginName string) ldapproto.DN {
		return ldapproto.DN(fmt.Sprintf("uid=%s,ou=users,%s", loginName, s.LDAPSuffix))
	}

	// anonymous bind
	conn.Query(ldapproto.BindRequest{
		Version:        3,
		Name:           "",
		Authentication: ldapproto.SimpleAuthentication(""),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode: ldapproto.ResultCodeSuccess,
	})

	// no username
	conn.Query(ldapproto.BindRequest{
		Version:        3,
		Name:           "",
		Authentication: ldapproto.SimpleAuthentication("bar"),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode: ldapproto.ResultCodeInvalidCredentials,
	})

	// no password
	conn.Query(ldapproto.BindRequest{
		Version:        3,
		Name:           userDN(s.LoginNamesWithoutAccess[0]),
		Authentication: ldapproto.SimpleAuthentication(""),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode:        ldapproto.ResultCodeUnwillingToPerform,
		DiagnosticMessage: "unauthenticated bind (DN with no password) disallowed",
	})

	// invalid DN
	conn.Query(ldapproto.BindRequest{
		Version:        3,
		Name:           "foo",
		Authentication: ldapproto.SimpleAuthentication("bar"),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode:        ldapproto.ResultCodeInvalidDNSyntax,
		DiagnosticMessage: `invalid DN: at "foo": missing "=" after <descr> in <attributeType>`,
	})

	// invalid version
	conn.Query(ldapproto.BindRequest{
		Version:        2,
		Name:           userDN(s.LoginNamesWithoutAccess[0]),
		Authentication: ldapproto.SimpleAuthentication("bar"),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode:        ldapproto.ResultCodeProtocolError,
		DiagnosticMessage: "historical protocol version requested, use LDAPv3 instead",
	})
	conn.Query(ldapproto.BindRequest{
		Version:        10,
		Name:           userDN(s.LoginNamesWithoutAccess[0]),
		Authentication: ldapproto.SimpleAuthentication("bar"),
	}).Expect(t, ldapproto.BindResponse{
		ResultCode:        ldapproto.ResultCodeProtocolError,
		DiagnosticMessage: "requested protocol version not supported",
	})

	for loginName, password := range s.Passwords {
		t.Run(string(loginName), func(t *testing.T) {
			// successful bind
			conn.Query(ldapproto.BindRequest{
				Version:        3,
				Name:           userDN(loginName),
				Authentication: ldapproto.SimpleAuthentication(password),
			}).Expect(t, ldapproto.BindResponse{
				ResultCode: ldapproto.ResultCodeSuccess,
			})

			// failed bind
			conn.Query(ldapproto.BindRequest{
				Version:        3,
				Name:           userDN(string(loginName)),
				Authentication: ldapproto.SimpleAuthentication(password + "1"),
			}).Expect(t, ldapproto.BindResponse{
				ResultCode: ldapproto.ResultCodeInvalidCredentials,
			})
		})
	}

	// unbind closes without a response
	conn.Query(ldapproto.UnbindRequest{}).ExpectClosed(t)

	// rejected SASL (for us, it does not make sense to support SASL
	// because all SASL mechanisms rely on horrendously outdated PBKDFs)
	//
	// NOTE: slapd disagrees and wants to proceed with SASL.
	// To get it to agree, we request a bogus SASL mechanism.
	conn = s.NewConnection(t)
	conn.Query(ldapproto.BindRequest{
		Version:        3,
		Name:           userDN(string(s.LoginNamesWithoutAccess[0])),
		Authentication: ldapproto.SASLAuthentication{Mechanism: "DUMMY"},
	}).Expect(t, ldapproto.BindResponse{
		ResultCode:        ldapproto.ResultCodeAuthMethodNotSupported, // TODO: fill actual response
		DiagnosticMessage: "only simple authentication is supported",
	})
}
