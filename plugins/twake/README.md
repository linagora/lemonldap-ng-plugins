# Twake - Integration Plugin

This plugin provides Twake integration for LemonLDAP::NG.

## Components

- **`TwakeWellknown`** — Serves `/.well-known/twake-configuration` with
  configurable JSON content
- **`TwakeAppAccounts`** — LDAP-based applicative account management:
  create, delete, and list accounts with auto-generated passwords

## Requirements

- LemonLDAP::NG >= 2.0.0
- LDAP backend configured for applicative accounts
- `Crypt::URandom` and `String::Random` Perl modules

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install twake
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-overrides.d/`, add
`::Plugins::TwakeWellknown, ::Plugins::TwakeAppAccounts` to `customPlugins`, and run
`llng-build-manager-files`.

## Configuration

In the Manager under **General Parameters** > **Plugins** > **Twake**:

| Parameter             | Description                                                  |
| --------------------- | ------------------------------------------------------------ |
| `twakeWellKnown`      | Key/value pairs served at `/.well-known/twake-configuration` |
| `twakeAppAccounts`    | Enable applicative account management                        |
| `twakeAppLdapBranch`  | LDAP branch where accounts are stored                        |
| `twakeAppEntryFields` | User attributes to copy to accounts (comma-separated)        |
| `twakeAdminTokens`    | Admin tokens for API access (comma/semicolon separated)      |

## Application accounts

The user manages the accounts on the `/deviceaccounts` page of the portal, with
at most 5 accounts. The limit is checked again once the account is written: if
several requests run at the same time, all of them may be refused, and the user
has to try again.

The password of each account is also added to the entry `uid=<mail>`, used to
log in with the mail address (Outlook). If this entry can't be updated after
several tries, the request fails with an error: a new account is not kept, and an
account to delete stays in the list, since its password would remain valid.
Only an administrator can remove an account whose `userPassword` is missing or
can't be read by the portal.

The directory must store the `{SSHA}` values as they are: if it hashes them
again, the plugin can't find the password of a deleted account in the entry
`uid=<mail>`, where it remains valid.

`POST /deviceaccounts/add` and `POST /deviceaccounts/del` expect a JSON body:

- **with the session cookie**, the `token` of the page is required, and is only
  valid in the same session. A custom `displayAppAccounts.tpl` template must keep
  the hidden field `token`. The request is refused (403) in the session of
  another user (Impersonation, ContextSwitching): the password would outlive that
  session. With Impersonation, do not hide `_user`, `uid` and `mail` all together
  (`impersonationHiddenAttributes`, `hiddenAttributes`): the plugin could not
  compare the users, and would refuse everybody. If every attribute is hidden
  (`/./`), nothing in the session shows the impersonation: the plugin can't
  refuse it. Without Impersonation, avoid session attributes whose name starts
  with `real_` (`impersonationPrefix`): except for the variables exported from
  LDAP, AD, DBI or Demo, they are taken for the ones of an impersonation made by
  a remote portal. The logs give the attribute.
- **from a script**, without session, use one of the `twakeAdminTokens` in the
  `Authorization` header, and give the user in the `user` field. The limit does
  not apply.
