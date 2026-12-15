// SPDX-FileCopyrightText: 2019 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package openldap

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/sapcc/go-bits/logg"
	"github.com/sapcc/go-bits/must"

	"github.com/majewsky/portunus/internal/crypt"
)

// Notes on these configuration templates:
//   - Only Portunus' own technical user has any sort of write access.
//   - The cn=portunus-viewers virtual group corresponds to Portunus' `LDAP.CanRead` permission.
//   - Users can read their own object, so that applications not using a service
//     user can discover group memberships of a logged-in user.
//   - TLSProtocolMin 3.3 means "TLS 1.2 or higher". (TODO select cipher suites according to recommendations)
//
// TODO when TLS is configured, also listen on ldap:///, but require StartTLS through `security minssf=256`.
//
// For what the format directives refer to, compare the fmt.Sprintf() call down below.
const configTemplateGeneral = `
include %[1]s/core.schema
include %[1]s/cosine.schema
include %[1]s/inetorgperson.schema
include %[1]s/nis.schema

include %[2]s/portunus.schema

access to dn.base="" by * read
access to dn.base="cn=Subschema" by * read

access to *
	by dn.base="cn=portunus,%[3]s" write
	by group.exact="cn=portunus-viewers,%[3]s" read
	by self read
	by anonymous auth
`
const configTemplateTLS = `
TLSCACertificateFile  "%[2]s/ca.pem"
TLSCertificateFile    "%[2]s/cert.pem"
TLSCertificateKeyFile "%[2]s/key.pem"
TLSProtocolMin 3.3
`
const configTemplateDatabase = `
database   mdb
maxsize    1073741824
suffix     "%[3]s"
rootdn     "cn=portunus,%[3]s"
rootpw     "%[4]s"
directory  "%[2]s/data"

index objectClass eq
`

// We do not use the OLC machinery for the memberOf attribute because
// portunus-server itself can do it much more easily. But that means we have to
// define the memberOf attribute on the schema level.
//
// Also, in order to work in as many scenarios as possible, we do not use the
// standard attribute name `memberOf`, but `isMemberOf` instead. (Some OpenLDAPs
// define the `memberOf` attribute even if you don't enable the memberof
// overlay.)
var customSchema = `
	attributetype ( 9999.1.1 NAME 'isMemberOf'
		DESC 'back-reference to groups this user is a member of'
		SUP distinguishedName )

	attributetype ( 9999.1.2 NAME 'sshPublicKey'
		DESC 'SSH public key used by this user'
		SUP name )

	objectclass ( 9999.2.1 NAME 'portunusPerson'
		DESC 'addon to objectClass person that adds Portunus-specific attributes'
		SUP top AUXILIARY
		MAY ( isMemberOf $ sshPublicKey ) )

`

// ^ The trailing empty line is important, otherwise slapd cannot correctly
// parse this file. ikr?

// ConfigOptions contains options that we need to configure slapd (the OpenLDAP server component).
type ConfigOptions struct {
	WithTLS             bool
	SlapdBinaryPath     string
	SchemaDirectory     string
	StateDirectory      string
	LDAPSuffix          string
	ServiceUserPassword string
	ListenAddress       string // optional, e.g. "localhost:389"; only set in tests at the moment
}

func generateServiceUserPassword() string {
	buf := make([]byte, 32)
	_ = must.Return(rand.Read(buf))
	return hex.EncodeToString(buf)
}

// PrepareConfig writes the configuration file for slapd and the custom schema
// extension into the StateDirectory.
//
// The caller is responsible for setting up the StateDirectory with the correct ownership,
// creating the "data/" subdirectory of StateDirectory, and placing TLS
// credentials in the StateDirectory if necessary.
//
// TODO: This bizarre separation of concerns will be resolved once the orchestrator
// is removed and this code will only be used for the conformance test.
func (opts *ConfigOptions) PrepareConfig(hasher crypt.PasswordHasher) error {
	opts.ServiceUserPassword = generateServiceUserPassword()

	configTemplates := []string{strings.TrimSpace(configTemplateGeneral)}
	if opts.WithTLS {
		configTemplates = append(configTemplates, strings.TrimSpace(configTemplateTLS))
	}
	configTemplates = append(configTemplates, strings.TrimSpace(configTemplateDatabase))

	config := fmt.Appendf(nil,
		strings.Join(configTemplates, "\n\n")+"\n",
		opts.SchemaDirectory,
		opts.StateDirectory,
		opts.LDAPSuffix,
		hasher.HashPassword(opts.ServiceUserPassword),
	)

	customSchemaPath := filepath.Join(opts.StateDirectory, "portunus.schema")
	err := os.WriteFile(customSchemaPath, []byte(customSchema), 0444)
	if err != nil {
		return err
	}

	slapdConfigPath := filepath.Join(opts.StateDirectory, "slapd.conf")
	return os.WriteFile(slapdConfigPath, config, 0444)
}

// Does not return. Call with `go`.
func (opts ConfigOptions) RunLDAPServer(ctx context.Context, fatalError func(msg string, args ...any), extraArgs ...string) {
	debugLogFlags := uint64(0)
	if logg.ShowDebug {
		// with PORTUNUS_DEBUG=true, turn on all debug logging except for package
		// traces (those might reveal user passwords in the logfile when bind
		// requests are logged)
		debugLogFlags = 0xFFFF &^ 0x12
	}

	bindURL := fmt.Sprintf("ldap://%s/", opts.ListenAddress)
	if opts.WithTLS {
		bindURL = fmt.Sprintf("ldaps://%s/", opts.ListenAddress)
	}

	cmd := exec.CommandContext(ctx, opts.SlapdBinaryPath, append(extraArgs,
		"-h", bindURL,
		"-f", filepath.Join(opts.StateDirectory, "slapd.conf"),
		// even for debugLogFlags == 0, giving `-d` is still important because its
		// presence keeps slapd from daemonizing)
		"-d", strconv.FormatUint(debugLogFlags, 10),
	)...)
	cmd.Stdin = nil
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	err := cmd.Run()
	if err != nil {
		fatalError("error encountered while running slapd: %s (since slapd logs to syslog only, check there for more information)", err.Error())
	}
}
