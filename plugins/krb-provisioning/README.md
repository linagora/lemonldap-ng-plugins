# Kerberos provisioning - on-the-fly KDC principal sync

This plugin provisions and resynchronizes a user's Kerberos principal **at
each real login and at each password change on the portal**, using the
cleartext password that LemonLDAP::NG already holds at those moments.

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
  password tab or in the change the directory forces after a reset, reaches
  Kerberos at once. Without it, the key would only follow at the next
  password login, which never comes for users who sign in by Kerberos SSO:
  such a sign-in carries no password.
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

- LemonLDAP::NG >= 2.23.2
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
| `krbPrincipalAttribute`     | Attribute holding the principal name, read from the resolved user entry (empty = login) | _(login)_    |
| `krbPrincipalFormat`        | `sprintf` template applied to `(login, realm)`               | `%s@%s`      |
| `krbDefaultPolicy`          | Kerberos policy applied to created principals (optional)     | _(empty)_    |
| `krbConnectTimeout`         | Hard time budget (seconds) for the whole kadmind operation   | `5`          |

The mapping is `principal = sprintf(krbPrincipalFormat, login, krbRealm)`,
where `login` is the value of `krbPrincipalAttribute`, read from the resolved
user entry (and, if the entry did not fetch it, from the session the UserDB
populated), or the login (`REMOTE_USER`) when that parameter is empty. The
principal is **never** derived from the typed login when the attribute is
configured but cannot be resolved — provisioning is skipped instead, so a
user authenticating through another backend or an alternate login attribute
cannot re-key someone else's principal. The attribute must therefore be part
of the UserDB's fetched attributes (`exportedVars`/`ldapExportedVars` for an
LDAP UserDB). Values that are empty or contain characters invalid in a
principal component (whitespace, `@`, `/`, NUL) are ignored.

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

Because the principal is resolved this early, `krbPrincipalAttribute` must name
an attribute already populated by the UserDB at `getUser` time (part of
`exportedVars`/`ldapExportedVars`). When empty (the default) the login
(`REMOTE_USER`) is used; when the attribute is configured but unresolved,
provisioning is skipped rather than falling back to the login (GHSA-rjgx). A
forced password change after a reset is the one exception: there the user is
already authenticated as themselves, so the principal falls back to their own
login if the attribute is not in the session.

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
7. Password changed on the portal, in the password tab or after a reset →
   `kinit` succeeds with the **new** password at once, without another login.

## Testing

```bash
./mcp/cli.js test krb-provisioning
```

The test suite mocks the kadmind backend (no real KDC needed) and covers the
mapping (including rejection of injection-prone logins), the no-op paths, the
non-blocking guarantee, the hard timeout (a hanging backend returns `PE_OK`
promptly), the password-never-logged constraint, and an **MFA** scenario
(external 2F) proving the principal is provisioned on the credentials request
and not lost across the OTP step. The tests skip when `Authen::Krb5::Admin` is
not installed.

## License

AGPL-3.0.
