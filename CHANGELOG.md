This project follows [semantic versioning](https://semver.org/spec/v2.0.0.html). If you believe that
SemVer was not adhered to in one of our releases, please open an issue.

# v2.3.0 (TBD)

Changes:

- The environment variable `PORTUNUS_SERVER_TRACER_LISTEN` enables a new debugging facility (not intended for productive use)
  that allows logging messages that are exchanged between the LDAP server and its clients.
- All dependencies were updated to their latest versions. Because of dependencies, Go 1.27 is now required.

Bugfixes:

- Fixed a crash when the LDAP.CanRead permission was given to the same user through memberships in multiple different groups.

# v2.2.0 (2026-02-20)

New features:

- User seeds can now provide the password in hashed form in the `password_hash` attribute.
  Providing the password explicitly through the `password` attribute is discouraged, but remains supported.

Changes:

- The `email` attribute of users now rejects values not containing an `@` sign.
  If you have existing user accounts breaking this rule, Portunus may fail on startup after upgrading.
  The following shell commands can be used to edit all offending user accounts:
  ```sh
  cd /var/lib/portunus
  jq <database.json >database.json.new '.users = (.users | map(if .email == null then . else .email = if .email | contains("@") then .email else .email + "@localhost" end end))'
  diff -u database.json database.json.new # verify the changes before applying them!
  mv database.json.new database.json
  ```
  This is considered a bugfix and not a backwards-incompatible change that would force a major version bump,
  because illformatted `email` attribute values may break downstream users and should always have been rejected.
- Instead of issuing CSRF tokens in its HTML forms, Portunus now expects `Sec-Fetch-Site: same-origin` on POST requests.
- The `portunus-login` cookie is now set with `SameSite=Strict`.
- All dependencies were updated to their latest versions. Because of dependencies, Go 1.25 is now required.

# v2.1.4 (2025-07-07)

Changes:

- Fix a regression crash on startup in v2.1.3.

# v2.1.3 (2025-07-07)

Changes:

- All dependencies were updated to their latest versions.
- The `Referrer-Policy` was relaxed from `no-referrer` to `strict-origin`.

# v2.1.2 (2025-04-15)

Changes:

- All dependencies were updated to their latest versions. Because of dependencies, Go 1.24 is now required.

# v2.1.1 (2023-12-30)

Bugfixes:

- Fix `PORTUNUS_GROUP_NAME_REGEX` and `PORTUNUS_USER_NAME_REGEX` not being read properly by the server process.

# v2.1.0 (2023-12-30)

New features:

- The configuration variables `PORTUNUS_GROUP_NAME_REGEX` and `PORTUNUS_USER_NAME_REGEX` have been added to expand the
  range of supported user and group names. If non-default name regexes are configured, Portunus will still enforce the
  POSIX account name regex for POSIX users and POSIX groups. Also, names with characters that have special meaning in
  LDAP DNs will always be rejected, regardless of what is configured. This protects against syntax injection attacks
  similar to SQL injections.

Changes:

- The size of the orchestrator binary that runs with root privileges has been reduced by about 10-15% by replacing
  usages of a regex engine with explicit string parsers.
- Binaries can now be installed with `go install` if `make` is not available for some reason.

# v2.0.0 (2023-12-27)

For relevant changes including backwards-incompatible changes, please refer to v2.0.0-beta.1 below.

# v2.0.0-beta.2 (2023-11-09)

Changes since beta.1:

- A bug was fixed where the LDAP server initialization could deadlock on databases with more than 64 users and groups.
- Interactive changes to the database will not fail anymore if there is an unrelated user with a seeded password.

# v2.0.0-beta.1 (2023-10-29)

**Backwards-incompatible changes:**

- Portunus now links libcrypt and requires several features that are specific to [libxcrypt][libxcrypt]. Most Linux
  distributions already use libxcrypt as their libcrypt in order to support non-ancient password hashes, so this
  requirement should hopefully not be too painful for Linux users. Note that Portunus must use the same libcrypt as its
  `slapd`, otherwise both parties might disagree on how password hashes work.

New features:

- With the move to libxcrypt, Portunus supports all the same strong password hashes that libxcrypt supports (such as
  bcrypt and yescrypt).
- Existing user accounts with weak password hashes in your Portunus database will continue to work. After the upgrade,
  instruct all your users to log into the Portunus UI once. Upon successful login, Portunus will transparently upgrade
  their stored password hashes to a stronger hash method. To enumerate users that have not been upgraded to a stronger
  hash method yet, use this command:
  ```sh
  jq -r '.users[] | select(.password | match("^\\{CRYPT\\}\\$5\\$")) | "\(.login_name) <\(.email)>"' < /var/lib/portunus/database.json
  ```
- While creating or updating a group, memberships can be adjusted (without needing to edit the individual users).

Changes:

- The core business logic was completely rewritten into a more modular design suitable for unit tests. Tests have been
  added to cover the logic core, including seeding and validation, the LDAP handling as well as the disk store handling.
  The only major gap in the automated test coverage is the UI, which is still being tested manually for the time being.
  At least one bug was discovered and fixed by the new test suite, and more bugs may have been fixed by accident during
  the rewrite. :)

[libxcrypt]: https://github.com/besser82/libxcrypt

# v1.1.0 (2022-08-19)

No changes since the last beta.

# v1.1.0-beta.2 (2022-08-07)

New features:

- The login form now also accepts the user's e-mail address instead of their login name.

# v1.1.0-beta.1 (2022-07-31)

New features:

- Add "sshPublicKey" attribute. This attribute can also be maintained by users via self-service.
- Add seeding to support statically-configured users and groups.

Changes:

- Update all Go library dependencies.
- Modernize build system to fully use Go modules. The go-bindata dependency has been removed.

# v1.0.0 (2020-01-01)

New features:

- The README now describes how to connect applications to Portunus.

Changes:

- Use the [xyrillian.css](https://github.com/majewsky/xyrillian.css) framework.

# v1.0.0-beta.5 (2019-07-12)

New features:

- Add optional email address field to user accounts.
- Export email address to LDAP as `email` attribute.

# v1.0.0-beta.4 (2019-07-10)

New features:

- Add LDAPS support.

# v1.0.0-beta.3 (2019-07-07)

Changes:

- Rename the `memberOf` attribute to `isMemberOf` to accommodate OpenLDAP
  versions that auto-define the `memberOf` attribute according to the
  slapo-memberof overlay.

# v1.0.0-beta.2 (2019-07-07)

Changes:

- Enable debug logging of slapd when `PORTUNUS_DEBUG` is set.

Bugfixes:

- Fix an error where the `portunus-viewers` virtual group could not be created
  in LDAP when it has no members.

# v1.0.0-beta.1 (2019-07-07)

Initial release.
