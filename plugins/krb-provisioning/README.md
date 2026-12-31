# Kerberos provisioning - on-the-fly KDC principal sync

This plugin provisions and resynchronizes a user's Kerberos principal **at
each real login**, and with a single backend **at each password change on the
portal** too, using the cleartext password that LemonLDAP::NG already holds at
those moments.

## Why

A dedicated MIT KDC keeps its principals in a separate, autonomous OpenLDAP
base. Kerberos cannot delegate authentication to the general identity
directory at `kinit` time: the KDC needs the **key derived from the password**
already present in its base. That key can only be built when someone sees the
cleartext password — and the SSO login, or a password change on the portal,
is exactly that moment.

On every password-based login, this plugin sets (or resets) the user's
Kerberos key equal to their current password, so they can then obtain tickets
(`kinit` / Kerberos SSO) against the KDC. It does **not** manage the KDC, the
realm, the `krbContainer`, or deprovisioning — those belong to the `pure-kdc`
project and a separate reconciliation job.

## Features

- **`betweenAuthAndData` hook** — runs right after the password is validated
  and **before** the second-factor gate, while the cleartext password is still
  on the request. This is deliberately _not_ `endAuth`: see [MFA](#mfa) below.
- **`passwordAfterChange` hook** — a password changed on the portal, in the
  password tab or in a reset by mail, reaches Kerberos at once. Without it, the
  key would only follow at the next password login, which never comes for users
  who sign in by Kerberos SSO: such a sign-in carries no password. **Not
  available with Choice or Combination**, see
  [Several backends](#several-backends). A change that the directory forces at
  login reaches Kerberos when the user signs in with the new password, just
  after.
- **Idempotent** — creates the principal on first login (`addprinc`), and
  resets its key on every subsequent login (`cpw`) to absorb password drift
  in the general directory.
- **Strictly non-blocking, with a hard timeout** — any kadmind error is logged
  and swallowed; the SSO authentication and the password change always go
  on. The whole
  kadmind operation runs in a forked child bounded by `krbConnectTimeout`
  (default **5 s**): an unresponsive kadmind — or the Kerberos LDAP behind it —
  is SIGKILLed after that delay and can never delay, let alone block, the login.
- **Silent no-op without a cleartext password** — cookie SSO, SAML/OIDC
  federation, SPNEGO: nothing to provision, no kadmin call.
- **Password never leaks** — it is used in memory only, never logged, and
  never passed as a command-line argument: the key is set through the
  `libkadm5` bindings in process, so it never reaches a shell or `/proc`.
- **In-memory `libkadm5` backend** — uses
  [`Authen::Krb5::Admin`](https://metacpan.org/pod/Authen::Krb5::Admin)
  exclusively. The module is a hard requirement; `init` disables the plugin
  (with a clear log) if it is missing rather than failing silently per login.

## Requirements

- LemonLDAP::NG >= 2.24.0
- **`Authen::Krb5::Admin`** — Debian: `libauthen-krb5-admin-perl`
  (declared as a dependency; installed automatically with the package).
- A reachable `kadmind`, a service principal (e.g. `lemonldap/admin@REALM`)
  and its keytab, readable only by the portal process.
- The KDC's `kadm5.acl` must grant the service principal **only** `inquire`,
  `add`, `changepw` and `modify` (no `delete`, no `*`):

  ```
  lemonldap/admin@REALM acmi
  ```

  `inquire` is required: each login first looks the principal up to choose
  between creating it and resetting its key. Without it kadmind answers
  `Unauthorized request: kadm5_get_principal`, the plugin then tries to create
  a principal that already exists, and the key is never resynchronized.
  Kerberos uses the first matching line, so put this one before any wildcard
  such as `*/admin@REALM *`.

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install krb-provisioning
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-overrides.d/`, add `::Plugins::KrbProvisioning`
to `customPlugins`, and run `llng-build-manager-files`.

## Configuration

In the Manager under **General Parameters** > **Plugins** > **Kerberos
provisioning**:

| Parameter                   | Description                                                  | Default      |
| --------------------------- | ------------------------------------------------------------ | ------------ |
| `krbProvisioningActivation` | Enable the plugin                                            | `0`          |
| `krbRealm`                  | Kerberos realm of the provisioned principals                 | _(required)_ |
| `krbAdminServer`            | `kadmind` server as `host[:port]`                            | _(required)_ |
| `krbServicePrincipal`       | Service principal used to authenticate to kadmind            | _(required)_ |
| `krbKeytab`                 | Path to the service principal's keytab                       | _(required)_ |
| `krbPrincipalAttribute`     | Exported variable holding the principal name, single-valued             | `uid`        |
| `krbProvisioningBackends`   | Backends allowed to provision, required with Choice or Combination ([see below](#several-backends)) | _(empty)_    |
| `krbPrincipalFormat`        | `sprintf` template applied to `(login, realm)`               | `%s@%s`      |
| `krbDefaultPolicy`          | Kerberos policy applied to created principals (optional)     | _(empty)_    |
| `krbConnectTimeout`         | Hard time budget (seconds) for the whole kadmind operation   | `5`          |

The mapping is `principal = sprintf(krbPrincipalFormat, value, krbRealm)`,
where `value` is the attribute `krbPrincipalAttribute` (`uid` if empty) of the
user entry found by the UserDB. The principal is **never** derived from the
login typed in the form, which may differ from the `uid` (login by mail
address, for example). If the attribute is missing, the user is not
provisioned and a warning names the attribute.

The attribute must be one of the exported variables of the UserDB
(`exportedVars`, `ldapExportedVars`, `dbiExportedVars`...). Give the name of the
**session variable**, with the same case, not the name of the LDAP attribute:
the plugin only reads the variable. No macro may have the same name, or
password changes would only reach Kerberos at the next password login.

- **LDAP**: `uid` is exported by default.
- **Active Directory**: there is usually no `uid`. Export `sAMAccountName` and
  set `krbPrincipalAttribute` to `sAMAccountName`.
- **DBI**: nothing is exported by default, so export the attribute.

Values that are empty or contain characters invalid in a principal component
(whitespace, `@`, `/`, NUL) are ignored.

**An attribute with several values is refused**, and the user is not
provisioned: nothing tells which value is the name of the user. LemonLDAP::NG
joins the values with `multiValuesSeparator`, so any value that contains this
separator is refused too. Keep the default separator (`; `), here and on a
remote portal used through `Proxy`.

> **Warning:** users must not be able to write the attribute that names their
> principal (`uid` by default) in their own directory entry. The plugin trusts
> this value: whoever can change it chooses the principal whose key is set.
> Check the access rules of the directory, and those of the applications that
> let users edit their profile.

### Several backends

With `Choice` or `Combination`, two directories may each have a user `bob`,
who are not the same person. `krbProvisioningBackends` lists the backends that
own the principals of the realm, separated by commas or spaces. The others
never provision.

| Authentication | Names to list                                                              |
| -------------- | -------------------------------------------------------------------------- |
| `Choice`       | Keys of `authChoiceModules`, for example `1_ldap`                          |
| `Combination`  | Names of the modules in `combModules`, for example `LDAP1`                 |
| Single backend | None: the list is ignored                                                  |

- **An empty list, or one without any declared backend, disables provisioning**
  with `Choice` and `Combination`. An error is logged when the portal starts.
- With `Combination`, list all the modules of the scheme, for authentication
  and for user data: `A`, `B` and `C` for `[A and B, C]`.
- When a choice is a `Combination`, or a module of a `Combination` is `Choice`,
  list both the outer and the inner name.
- LemonLDAP::NG 3.0 uses the choices as soon as `authChoiceModules` is not
  empty, whatever `authentication` is: list their names there too, or remove the
  choices that are no longer used.

**With several backends, only a password login provisions.** After a password
change on the portal, LemonLDAP::NG does not tell for sure which backend the
account belongs to, so the Kerberos key keeps the old password until the next
password login. Users who only sign in by Kerberos SSO must therefore sign in
once with their new password. Until then, `kinit` only accepts the old one.
This also applies when only `passwordDB` is `Choice` or `Combination`.

With `Combination`, a user may also not be provisioned **at login** when a first
scheme has failed. With `[M and S, M] or [M, S]`, where `M` is an LDAP directory
and `S` a database, a user who signs in through the second scheme is skipped:
the LDAP module may have used the entry found by the first scheme, and the
database does not tell which entry it was. Take the user data from the
directory in the second scheme (`[M]`) if these users must be provisioned.

### Password changes on the portal

With a single backend, the principal name is recorded in the session when the
user authenticates, with or without a password, in the variable `_krbLogin`. A password
changed in the password tab only sets the key of this principal, and only if
the session still describes the same user. Otherwise a warning is logged, and
the key follows at the next password login. This is the case of:

- **sessions opened before the plugin was updated**, or enabled: they do not
  hold the variable. Users have to sign in again;
- **sessions opened without authentication**, by StayConnected or AutoSignin;
- **sessions of somebody else**, opened with Impersonation or
  ContextSwitching: a password changed there provisions nothing, neither for
  the user who signed in nor for the other one;
- sessions that a refresh has moved to another entry, for example when a mail
  address used to sign in has been given to another user.

In a reset by mail, or by the REST server, the name comes from the entry that
LemonLDAP::NG has found for this reset.

### Authentication modules

The password must have been verified in the same request, by a module based on
the login form (LDAP, Active Directory, DBI, REST, Radius, PAM, Proxy, Demo...).
A custom module must extend `Lemonldap::NG::Portal::Auth::_WebForm`.

**`Proxy` does not provision when `proxyAuthServiceImpersonation` is set**, even
for users who impersonate nobody: the remote portal may then open the session of
another user, and does not tell.

The plugin trusts the identity given by the authentication module. If the remote
portal of a `Remote` module, or a SAML, OpenID Connect or CAS provider, lets a
user impersonate another one, the portal opens the session of the latter: a
password changed there changes the password and the key of this other user. Keep
`portalRequireOldPassword` enabled in this case.

> **Note:** do not enable `storePassword` for this plugin. The password is only
> needed transiently, in memory, for the duration of the kadmin call.

## MFA

With multi-factor authentication, the OTP is submitted in a **second** request
that carries no password and only re-runs `buildCookie` + `endAuth`. Hooking
`endAuth` would therefore see an empty `$req->data->{password}` and never
provision MFA users. The plugin hooks `betweenAuthAndData` instead, which runs
on the **credentials** request, right after the password is validated and
before the second-factor gate — so provisioning happens exactly once, with the
password, regardless of whether a second factor follows.

Consequence: the Kerberos key is set as soon as the password is validated,
even if the user later fails or abandons the second factor. This is consistent
with Kerberos itself, which is single-factor by design and cannot enforce the
SSO's OTP at `kinit` time — the password was genuinely validated against the
directory, which is the guarantee that matters for setting the key.

The principal is resolved from the user entry at this early stage, and recorded
in the session for later password changes.

## Acceptance criteria

1. First login of a known user → principal `<uid>@REALM` created; `kinit`
   succeeds with that password.
2. Repeated login → no error, `kinit` keeps working (idempotent `cpw`).
3. Password changed in the general directory, then new SSO login → `kinit`
   succeeds with the **new** password (resync).
4. `kadmind` down or **unresponsive** during a login → SSO **still succeeds**,
   and the login is never delayed more than `krbConnectTimeout` (failure
   logged, non-blocking).
5. Cookie SSO (no re-entry) → no kadmin call.
6. The password appears in no log and in no `/proc` entry.
7. Single backend, password changed on the portal, in the password tab or in a
   reset by mail → `kinit` succeeds with the **new** password at once, without
   another login.
   Password changed in the session of another user (Impersonation,
   ContextSwitching) → no kadmin call.
8. `Choice` or `Combination`, password changed on the portal → `kinit` succeeds
   with the **new** password after the next password login.

## Testing

```bash
./mcp/cli.js test krb-provisioning
```

The test suite mocks the kadmind backend (no real KDC needed) and covers the
mapping (including rejection of injection-prone logins), the selection of the
backends with Choice and Combination, the sessions that describe another user
(Impersonation, ContextSwitching, Proxy, refresh), the no-op paths, the
non-blocking guarantee, the hard timeout (a hanging backend returns `PE_OK`
promptly), the password-never-logged constraint, and an **MFA** scenario
(external 2F) proving the principal is provisioned on the credentials request
and not lost across the OTP step. The tests skip when `Authen::Krb5::Admin` is
not installed. One test uses a real `slapd`, and only runs when `LLNGTESTLDAP`
is set to `1`.

## License

AGPL-3.0.
