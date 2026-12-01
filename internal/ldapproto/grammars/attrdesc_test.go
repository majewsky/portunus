// SPDX-FileCopyrightText: 2026 Stefan Majewsky <majewsky@gmx.net>
// SPDX-License-Identifier: GPL-3.0-only

package grammars_test

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/majewsky/portunus/internal/ldapproto"
	"github.com/majewsky/portunus/internal/ldapproto/grammars"
	"go.xyrillian.de/gg/assert"
)

// shorthands for use in the testcase constructions
func ad(typeStr string, options ...string) grammars.AttributeDescription {
	if strings.Contains(typeStr, ".") {
		return grammars.AttributeDescription{OID: ldapproto.OID(typeStr), Options: options}
	} else {
		return grammars.AttributeDescription{Descriptor: typeStr, Options: options}
	}
}

var adTestCases = []struct {
	Raw        ldapproto.AttributeDescription
	Structured grammars.AttributeDescription
	Error      any
}{
	// test the examples from [RFC 4512, section 2.5]
	{
		Raw:        "2.5.4.0",
		Structured: ad("2.5.4.0"),
	},
	{
		Raw:        "cn;lang-de;lang-en",
		Structured: ad("cn", "lang-de", "lang-en"),
	},
	{
		Raw:        "owner",
		Structured: ad("owner"),
	},
	// previous fuzzing failures
	{
		Raw:   "A;",
		Error: `at "": missing <option> after ';' in <attributedescription>`,
	},
	// our own test cases (mostly for coverage)
	{
		Raw:   "",
		Error: `at "": missing <attributedescription>`,
	},
	{
		Raw:   ldapproto.AttributeDescription(append([]byte("cn;"), 0x80)),
		Error: "at \"cn;\uFFFD\": not a valid UTF-8 string",
	},
	{
		Raw:   "cn;#ldap",
		Error: `at "#ldap": <option> in <attributedescription> starts with forbidden character '#'`,
	},
	{
		Raw:   "#ldap;lang-de",
		Error: `at "#ldap;lang-de": <descr> in <attributeType> starts with forbidden character '#'`,
	},
	{
		Raw:   "1.;lang-de",
		Error: `at "1.;lang-de": <numericoid> in <attributeType> ends with forbidden character '.'`,
	},
	{
		Raw:   "1.1 with lang-de",
		Error: `expected ";" after <attributetype>, but found ' '`,
	},
}

func TestAttributeDescription(t *testing.T) {
	for _, tc := range adTestCases {
		t.Run(string(tc.Raw), func(t *testing.T) {
			actual, err := grammars.ParseAttributeDescription(tc.Raw)
			if !assert.ErrEqual(t, err, tc.Error) {
				t.FailNow()
			}
			if tc.Error == nil {
				assert.Equal(t, actual, tc.Structured)
				assert.Equal(t, actual.String(), tc.Raw)
			}
		})
	}
}

func FuzzAttributeDescription(f *testing.F) {
	for _, tc := range adTestCases {
		f.Add(string(tc.Raw))
	}

	// ground truth: a regex built from the ABNF in [RFC 4512, section 2.5]
	// (each variable is named after the respective ABNF production)
	var (
		numberPattern     = `(?:[0-9]|[1-9][0-9]+)`
		numericoidPattern = fmt.Sprintf(`%[1]s(?:\.%[1]s)+`, numberPattern)
		keystringPattern  = `[A-Za-z][A-Za-z0-9-]*`
		optionPattern     = `[A-Za-z0-9-]+`

		rx = regexp.MustCompile(fmt.Sprintf(`^(?:%[1]s|%[2]s)(?:;%[3]s)*$`, numericoidPattern, keystringPattern, optionPattern))
	)

	f.Fuzz(func(t *testing.T, raw string) {
		if !utf8.ValidString(raw) {
			return // not interesting
		}

		// check that `raw` only parses if and only if the regexp also accepts it
		ad, err := grammars.ParseAttributeDescription(ldapproto.AttributeDescription(raw))
		matches := rx.MatchString(raw)
		t.Logf("input = %q", raw)
		if matches && err != nil {
			t.Fatalf("regexp matches, but ParseAttributeDescription says: %s", err.Error())
		} else if !matches && err == nil {
			t.Fatalf("regexp does not match, but ParseAttributeDescription produces: %#v", ad)
		}

		if matches {
			assert.Equal(t, ad.String(), ldapproto.AttributeDescription(raw))
		}
	})
}
