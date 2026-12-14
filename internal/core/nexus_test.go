// SPDX-FileCopyrightText: 2023 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package core_test

import (
	"testing"

	"github.com/sapcc/go-bits/errext"
	"go.xyrillian.de/gg/assert"

	"github.com/majewsky/portunus/internal/core"
	"github.com/majewsky/portunus/internal/ldapmodel"
)

// NOTE: Most actual test coverage for the Nexus (esp. the validation logic) is
// in the seed tests. These tests cover some specific behaviors that are
// irrelevant to the seeding, but important for UI workflows.

func TestDryRun(t *testing.T) {
	// This test checks the behavior of the `UpdateOptions.DryRun` flag.
	ctx := t.Context()

	vcfg := core.GetValidationConfigForTests()
	hasher := &core.NoopHasher{}
	nexus := core.NewNexus(nil, vcfg, hasher, ldapmodel.Build("dc=example,dc=org"))
	var actualDB core.Database
	nexus.AddListener(ctx, func(db core.Database) {
		actualDB = db
	})

	// load a minimal database
	actionLoadEmpty := func(db *core.Database) errext.ErrorSet {
		db.Users = []core.User{{
			LoginName:  "minuser",
			GivenName:  "Minimal",
			FamilyName: "User",
		}}
		db.Groups = []core.Group{{
			Name:             "mingroup",
			LongName:         "Minimal Group",
			MemberLoginNames: core.GroupMemberNames{},
		}}
		return nil
	}
	errs := nexus.Update(actionLoadEmpty, nil)
	expectNoErrors(t, errs)
	assert.Equal(t, actualDB.Users[0].FullName(), "Minimal User")

	// an action that fails...
	actionFail := func(db *core.Database) (errs errext.ErrorSet) {
		db.Users[0].GivenName = "Changed"
		errs.Addf("error from action")
		return
	}

	// ...will behave the same with DryRun and without
	errs = nexus.Update(actionFail, &core.UpdateOptions{DryRun: true})
	expectTheseErrors(t, errs, "error from action")
	assert.Equal(t, actualDB.Users[0].FullName(), "Minimal User")

	errs = nexus.Update(actionFail, nil)
	expectTheseErrors(t, errs, "error from action")
	assert.Equal(t, actualDB.Users[0].FullName(), "Minimal User")

	// an action that succeeds...
	counter := 0
	actionSucceed := func(db *core.Database) (errs errext.ErrorSet) {
		db.Users[0].GivenName = "Changed"
		counter++
		return
	}

	// ...will run, but not be committed under DryRun
	errs = nexus.Update(actionSucceed, &core.UpdateOptions{DryRun: true})
	expectNoErrors(t, errs)
	assert.Equal(t, actualDB.Users[0].FullName(), "Minimal User")
	assert.Equal(t, counter, 1)

	errs = nexus.Update(actionSucceed, nil)
	expectNoErrors(t, errs)
	assert.Equal(t, actualDB.Users[0].FullName(), "Changed User")
	assert.Equal(t, counter, 2)
}
