// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package nativeldap

import (
	. "go.xyrillian.de/gg/option"

	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapmodel"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/ldapproto/grammars"
	"github.com/majewsky/portunus/internal/ldapschema"
)

func handleBindRequest(req ldapproto.BindRequest, state *ConnectionState, ctl Controls) ldapproto.BindResponse {
	if result, ok := ctl.Err.Unpack(); ok {
		return ldapproto.BindResponse{Result: result}
	}

	dn, password, err := parseBindRequest(req)
	if result, ok := err.Unpack(); ok {
		return ldapproto.BindResponse{Result: result}
	}

	if password == "" {
		// reset to anonymous auth state if both username and password empty [RFC 4513, section 5.1.1]
		state.Auth = None[AuthenticationState]()
		return ldapproto.BindResponse{Result: ldapproto.ResultCodeSuccess.Into()}
	}

	// A classic timing side-channel attack on AuthN is to observe whether errors
	// happen fast or slow. In a naive implementation, there will be an early
	// return if the user account does not exist, which will be significantly
	// faster because no password hash was checked.
	//
	// To avoid this, we always perform _some_ sort of password check.
	// If !ok, user.PasswordHash == "", which CheckPasswordHash() can deal with.
	lookupResult, _ := ldapschema.LookupEntry(state.Nexus.DITRootEntry(), dn)
	user, ok := lookupResult.(ldapmodel.UserEntry)
	ok = ok && state.Nexus.PasswordHasher().CheckPasswordHash(password, user.PasswordHash)
	if !ok {
		// result code mandated by [RFC 4513, section 5.1.3]
		return ldapproto.BindResponse{Result: ldapproto.ResultCodeInvalidCredentials.Into()}
	}

	// lookup user permissions
	userWithPerms, ok := state.Nexus.FindUser(func(u core.User) bool {
		return u.LoginName == user.LoginName
	})
	if !ok {
		// this branch is very hard to reach: the user must have been deleted
		// concurrently between the lookups of `user` and `userWithPerms`
		return ldapproto.BindResponse{Result: ldapproto.ResultCodeInvalidCredentials.Into()}
	}

	state.Auth = Some(AuthenticationState{
		LoginName:   user.LoginName,
		CanReadSelf: true,
		CanReadAll:  userWithPerms.Perms.LDAP.CanRead,
	})
	return ldapproto.BindResponse{Result: ldapproto.ResultCodeSuccess.Into()}
}

func parseBindRequest(req ldapproto.BindRequest) (dn grammars.DN, password string, errResult Option[ldapproto.Result]) {
	if req.Version != 3 {
		// match OpenLDAP error message
		msg := "requested protocol version not supported"
		if req.Version < 3 {
			msg = "historical protocol version requested, use LDAPv3 instead"
		}
		// result code mandated by [RFC 4511, section 4.2];
		// also, ResultCodeProtocolError must only be used for exactly this rejection of a BindRequest [RFC 4511, section 4.2.2]
		errResult = Some(ldapproto.ResultCodeProtocolError.With(msg))
		return
	}

	if auth, ok := req.Authentication.(ldapproto.SimpleAuthentication); ok {
		password = string(auth)
	} else {
		// result code mandated by [RFC 4511, section 4.2] and [RFC 4513, section 5.2]
		errResult = Some(ldapproto.ResultCodeAuthMethodNotSupported.With("only simple authentication is not supported"))
		return
	}

	dn, err := grammars.ParseDN(req.Name)
	if err != nil {
		errResult = Some(ldapproto.ResultCodeInvalidDNSyntax.With("invalid DN: " + err.Error()))
		return
	}

	if len(dn) == 0 && password != "" {
		// undefined behavior according to [RFC 4513, section 5.1.2]; we match OpenLDAP's response
		errResult = Some(ldapproto.ResultCodeInvalidCredentials.Into())
		return
	}

	if len(dn) != 0 && password == "" {
		// reject unauthenticated bind requests [RFC 4513, section 5.1.2];
		// match OpenLDAP error message
		errResult = Some(ldapproto.ResultCodeUnwillingToPerform.With("unauthenticated bind (DN with no password) disallowed"))
		return
	}

	return dn, password, None[ldapproto.Result]()
}
