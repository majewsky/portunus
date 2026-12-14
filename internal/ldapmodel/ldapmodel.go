// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

// Package ldapmodel contains our instantiation of the Directory Information Tree (DIT) according to [RFC4512].
package ldapmodel

import (
	"github.com/sapcc/go-bits/logg"

	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/ldapproto/grammars"
	"github.com/majewsky/portunus/internal/ldapschema"
)

func rdn(descriptor, encodedValue string) grammars.RelativeDN {
	return grammars.RelativeDN{
		grammars.AttributeValueAssertion{
			Descriptor:   descriptor,
			EncodedValue: encodedValue,
		},
	}
}

// Build populates the DIT and returns its root entry.
// This must be called once at program startup with the argument of $PORTUNUS_LDAP_SUFFIX.
//
// NOTE: The weird curried function signature is necessary because core.NewNexus() takes the function that this function returns.
// It cannot call ldapmodel.Build() directly because that would cause an import cycle.
func Build(ldapSuffix ldapproto.DN) func(core.Nexus) ldapschema.Entry {
	// check that `ldapSuffix` is well-formed
	dn, err := grammars.ParseDN(ldapSuffix)
	if err != nil {
		logg.Fatal("invalid value for PORTUNUS_LDAP_SUFFIX: %s", err.Error())
	}
	for _, rdn := range dn {
		_, ok := rdn.ExpectOneDescriptor("dc")
		if !ok {
			// TODO: should also check that the value is a domain name (currently done by orchestrator using grammars.IsLDAPSuffix)
			logg.Fatal("invalid value for PORTUNUS_LDAP_SUFFIX: expected only RDNs of the form %q, but got %q", `dc=<domain>`, rdn.String())
		}
	}

	return func(nexus core.Nexus) ldapschema.Entry {
		// create the part of the DIT that's always the same
		root := StaticEntry{
			Subordinates: []ldapschema.Entry{
				StaticEntry{
					RelativeDN:   rdn("cn", "nobody"),
					Subordinates: nil,
				},
				StaticEntry{
					RelativeDN:          rdn("ou", "users"),
					GetSubordinateFunc:  getUserFunc(nexus),
					AllSubordinatesFunc: allUsersFunc(nexus),
				},
				StaticEntry{
					RelativeDN:          rdn("ou", "groups"),
					GetSubordinateFunc:  getGroupFunc(nexus, false),
					AllSubordinatesFunc: allGroupsFunc(nexus, false),
				},
				StaticEntry{
					RelativeDN:          rdn("ou", "posix-groups"),
					GetSubordinateFunc:  getGroupFunc(nexus, true),
					AllSubordinatesFunc: allGroupsFunc(nexus, true),
				},
			},
		}

		// nest below the selected suffix
		for _, rdn := range dn {
			root.RelativeDN = rdn
			root = StaticEntry{
				Subordinates: []ldapschema.Entry{root},
			}
		}

		return root
	}
}
