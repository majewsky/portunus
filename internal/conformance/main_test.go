// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package conformance

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sapcc/go-bits/errext"
	"github.com/sapcc/go-bits/must"
	"go.xyrillian.de/gg/assert"
	. "go.xyrillian.de/gg/option"
	"go.xyrillian.de/gg/options"

	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/crypt"
	"github.com/majewsky/portunus/internal/ldap"
	"github.com/majewsky/portunus/internal/ldapmodel"
	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/openldap"
)

const (
	slapdAddress = "127.0.0.1:3891" // like port 389, but a high port, so we do not need root
	ldapSuffix   = "dc=conformance-test,dc=example,dc=com"
)

func TestConformance(t *testing.T) {
	slapdBinaryPath, err := exec.LookPath(cmp.Or(os.Getenv("PORTUNUS_SLAPD_BINARY"), "slapd"))
	if err != nil {
		t.Skipf("OpenLDAP does not appear to be installed: %s (set $PORTUNUS_SLAPD_BINARY to use a non-standard install path)", err.Error())
	}

	schemaDirPath := cmp.Or(os.Getenv("PORTUNUS_SLAPD_SCHEMA_DIR"), "/etc/openldap/schema")
	fi, err := os.Stat(schemaDirPath)
	if err == nil && !fi.IsDir() {
		err = &os.PathError{Op: "stat", Path: schemaDirPath, Err: errors.New("not a directory")}
	}
	if err != nil {
		t.Skipf("OpenLDAP does not appear to be installed: %s (set $PORTUNUS_SLAPD_SCHEMA_DIR to override the default; the directory must contain slapd's default schema definitions)", err.Error())
	}

	// start slapd (unfortunately the handling of slapd is a bit convoluted;
	// we both need to make sure that we clean it up properly on test exit, but
	// also it stopping at test exit must not be reported as an error)
	opts := openldap.ConfigOptions{
		WithTLS:         false,
		SlapdBinaryPath: slapdBinaryPath,
		SchemaDirectory: schemaDirPath,
		StateDirectory:  t.TempDir(),
		LDAPSuffix:      ldapSuffix,
		ListenAddress:   slapdAddress,
	}
	hasher := must.ReturnT(crypt.NewPasswordHasher())(t)
	must.SucceedT(t, opts.PrepareConfig(hasher))
	must.SucceedT(t, os.MkdirAll(filepath.Join(opts.StateDirectory, "data"), 0777))
	func() {
		ctx, cancel := context.WithCancel(t.Context())
		shuttingDown := false
		onError := func(msg string, args ...any) {
			if !shuttingDown {
				t.Fatalf(msg, args...)
			}
		}
		go opts.RunLDAPServer(ctx, onError)
		t.Cleanup(func() {
			shuttingDown = true
			cancel()
			time.Sleep(100 * time.Millisecond)
		})
	}()

	// setup a Nexus with some test objects (a no-op update is needed to apply the seed)
	vcfg := core.GetValidationConfigForTests()
	seed, errs := core.ReadDatabaseSeed("fixtures/seed.json", vcfg)
	if !assert.ErrsEqual[errext.ErrorSet](t, errs, []error(nil)) {
		t.FailNow()
	}
	passwords := map[string]string{}
	for idx, user := range seed.Users {
		pwd := hex.EncodeToString(core.GenerateRandomKey(16))
		passwords[string(user.LoginName)] = pwd
		user.Password = core.StringSeed(pwd)
		seed.Users[idx] = user
	}

	nexus := core.NewNexus(seed, vcfg, hasher, ldapmodel.Build(ldapSuffix))
	errs = nexus.Update(func(d *core.Database) errext.ErrorSet { return nil }, nil)
	if !assert.ErrsEqual[errext.ErrorSet](t, errs, []error(nil)) {
		t.FailNow()
	}

	// fill slapd database (this also waits for slapd to be finished starting)
	func() {
		conn := must.ReturnT(ldap.Connect(ldap.ConnectionOptions{
			DNSuffix:     ldapSuffix,
			Password:     opts.ServiceUserPassword,
			HostOverride: slapdAddress,
		}))(t)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var wg sync.WaitGroup
		wg.Go(func() {
			adapter := ldap.NewAdapter(nexus, conn)
			must.SucceedT(t, adapter.Run(ctx))
		})

		time.Sleep(10 * time.Millisecond) // give the Adapter some time to complete outstanding actions
		cancel()
		wg.Wait()

		must.SucceedT(t, conn.Close())
	}()

	// helpers
	var (
		loginNamesWithAccess    []string
		loginNamesWithoutAccess []string
	)
	for _, group := range seed.Groups {
		if options.FromPointer(group.Permissions.LDAP.CanRead) == Some(true) {
			for _, loginName := range group.MemberLoginNames {
				if !slices.Contains(loginNamesWithAccess, string(loginName)) {
					loginNamesWithAccess = append(loginNamesWithAccess, string(loginName))
				}
			}
		}
	}
	for _, user := range seed.Users {
		if !slices.Contains(loginNamesWithAccess, string(user.LoginName)) {
			loginNamesWithoutAccess = append(loginNamesWithoutAccess, string(user.LoginName))
		}
	}
	userDN := func(loginName string) ldapproto.DN {
		return ldapproto.DN(fmt.Sprintf("uid=%s,ou=users,%s", loginName, ldapSuffix))
	}

	// check that bind requests work the same
	t.Run("binds", func(t *testing.T) {
		conn := NewConnection(t, nexus, opts)
		defer conn.Close(t)

		// anonymous bind
		conn.Query(t, ldapproto.BindRequest{
			Version:        3,
			Name:           "",
			Authentication: ldapproto.SimpleAuthentication(""),
		})

		// no username
		conn.Query(t, ldapproto.BindRequest{
			Version:        3,
			Name:           "",
			Authentication: ldapproto.SimpleAuthentication("bar"),
		})

		// no password
		conn.Query(t, ldapproto.BindRequest{
			Version:        3,
			Name:           userDN(loginNamesWithoutAccess[0]),
			Authentication: ldapproto.SimpleAuthentication(""),
		})

		// invalid DN
		conn.Query(t, ldapproto.BindRequest{
			Version:        3,
			Name:           "foo",
			Authentication: ldapproto.SimpleAuthentication("bar"),
		})

		// invalid version
		conn.Query(t, ldapproto.BindRequest{
			Version:        2,
			Name:           userDN(loginNamesWithoutAccess[0]),
			Authentication: ldapproto.SimpleAuthentication("bar"),
		})

		for loginName, password := range passwords {
			t.Run(loginName, func(t *testing.T) {
				// successful bind
				conn.Query(t, ldapproto.BindRequest{
					Version:        3,
					Name:           userDN(loginName),
					Authentication: ldapproto.SimpleAuthentication(password),
				})

				// failed bind
				conn.Query(t, ldapproto.BindRequest{
					Version:        3,
					Name:           userDN(loginName),
					Authentication: ldapproto.SimpleAuthentication(password + "1"),
				})
			})
		}
	})
}
