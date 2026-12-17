// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package test

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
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

var (
	slapdInstanceIndex atomic.Uint64
	slapdWarnOnce      sync.Once
)

// Setup contains the environment for a test of the nativeldap implementation.
type Setup struct {
	// core components
	Nexus      core.Nexus
	LDAPSuffix ldapproto.DN
	Seed       core.DatabaseSeed

	// precomputed helpers
	LoginNamesWithAccess    []string
	LoginNamesWithoutAccess []string
	Passwords               map[string]string // keyed on login name

	// state
	slapdAddress string // empty if slapd is not running in this test
}

// NewSetup sets up a test for the nativeldap implementation.
// If OpenLDAP is installed, it will be used for conformance testing.
// Otherwise, nativeldap will only be tested on its own.
func NewSetup(t *testing.T, seedPath string) Setup {
	idx := slapdInstanceIndex.Add(1)
	s := Setup{
		Passwords: make(map[string]string),
		// choose a unique DN suffix for each test
		LDAPSuffix: ldapproto.DN(fmt.Sprintf("dc=test-%4x,dc=example,dc=com", sha256.Sum256([]byte(strconv.FormatUint(idx, 10))))),
		// choose a unique high port for each slapd process, so tests can run in parallel
		// (this attribute will be cleared if tryRunSlapd() finds that slapd cannot be run)
		slapdAddress: fmt.Sprintf("localhost:%d", idx+3890),
	}

	// load the requested seed, and randomize user passwords to avoid a dependency on hardcoded passwords
	vcfg := core.GetValidationConfigForTests()
	seed, errs := core.ReadDatabaseSeed(seedPath, vcfg)
	if !assert.ErrsEqual[errext.ErrorSet](t, errs, []error(nil)) {
		t.FailNow()
	}
	for idx, user := range seed.Users {
		pwd := hex.EncodeToString(core.GenerateRandomKey(16))
		user.Password = core.StringSeed(pwd)
		s.Passwords[string(user.LoginName)] = pwd
		seed.Users[idx] = user
	}
	s.Seed = *seed

	// setup a Nexus with some test objects (a no-op update is needed to apply the seed)
	hasher := must.ReturnT(crypt.NewPasswordHasher())(t)
	s.Nexus = core.NewNexus(seed, vcfg, hasher, ldapmodel.Build(s.LDAPSuffix))
	errs = s.Nexus.Update(func(d *core.Database) errext.ErrorSet { return nil }, nil)
	if !assert.ErrsEqual[errext.ErrorSet](t, errs, []error(nil)) {
		t.FailNow()
	}

	s.tryRunSlapd(t, hasher)

	// precompute helpers
	for _, group := range s.Seed.Groups {
		if options.FromPointer(group.Permissions.LDAP.CanRead) == Some(true) {
			for _, loginName := range group.MemberLoginNames {
				if !slices.Contains(s.LoginNamesWithAccess, string(loginName)) {
					s.LoginNamesWithAccess = append(s.LoginNamesWithAccess, string(loginName))
				}
			}
		}
	}
	for _, user := range s.Seed.Users {
		if !slices.Contains(s.LoginNamesWithAccess, string(user.LoginName)) {
			s.LoginNamesWithoutAccess = append(s.LoginNamesWithoutAccess, string(user.LoginName))
		}
	}

	return s
}

func (s *Setup) tryRunSlapd(t *testing.T, hasher crypt.PasswordHasher) {
	slapdBinaryPath, err := exec.LookPath(cmp.Or(os.Getenv("PORTUNUS_SLAPD_BINARY"), "slapd"))
	if err != nil {
		slapdWarnOnce.Do(func() {
			t.Run("openldap-conformance", func(t *testing.T) {
				t.Skipf("OpenLDAP does not appear to be installed: %s (set $PORTUNUS_SLAPD_BINARY to use a non-standard install path)", err.Error())
			})
		})
		s.slapdAddress = ""
		return
	}

	schemaDirPath := cmp.Or(os.Getenv("PORTUNUS_SLAPD_SCHEMA_DIR"), "/etc/openldap/schema")
	fi, err := os.Stat(schemaDirPath)
	if err == nil && !fi.IsDir() {
		err = &os.PathError{Op: "stat", Path: schemaDirPath, Err: errors.New("not a directory")}
	}
	if err != nil {
		slapdWarnOnce.Do(func() {
			t.Run("openldap-conformance", func(t *testing.T) {
				t.Skipf("OpenLDAP does not appear to be installed: %s (set $PORTUNUS_SLAPD_SCHEMA_DIR to override the default; the directory must contain slapd's default schema definitions)", err.Error())
			})
		})
		s.slapdAddress = ""
		return
	}

	// start slapd (unfortunately the handling of slapd is a bit convoluted;
	// we both need to make sure that we clean it up properly on test exit, but
	// also it stopping at test exit must not be reported as an error)
	opts := openldap.ConfigOptions{
		WithTLS:         false,
		SlapdBinaryPath: slapdBinaryPath,
		SchemaDirectory: schemaDirPath,
		StateDirectory:  t.TempDir(),
		LDAPSuffix:      string(s.LDAPSuffix),
		ListenAddress:   s.slapdAddress,
	}
	must.SucceedT(t, opts.PrepareConfig(hasher))
	must.SucceedT(t, os.MkdirAll(filepath.Join(opts.StateDirectory, "data"), 0777))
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

	// fill slapd database (this also waits for slapd to be finished starting)
	func() {
		conn := must.ReturnT(ldap.Connect(ldap.ConnectionOptions{
			DNSuffix:     string(s.LDAPSuffix),
			Password:     opts.ServiceUserPassword,
			HostOverride: s.slapdAddress,
		}))(t)

		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()

		var wg sync.WaitGroup
		wg.Go(func() {
			adapter := ldap.NewAdapter(s.Nexus, conn)
			must.SucceedT(t, adapter.Run(ctx))
		})

		time.Sleep(10 * time.Millisecond) // give the Adapter some time to complete outstanding actions
		cancel()
		wg.Wait()

		must.SucceedT(t, conn.Close())
	}()
}
