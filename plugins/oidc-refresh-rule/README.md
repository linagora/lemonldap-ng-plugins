# OIDC Refresh Rule — check the RP access rule at refresh

LLNG checks the access rule of an OIDC RP (`oidcRPMetaDataOptionsRule`) when
tokens are first issued (authorization, password grant, client credentials...).
It does not check it when a refresh token is used. A user
who lost access to the RP keeps getting access tokens:

- with an **online** refresh token, until the SSO session ends;
- with an **offline** refresh token, until the token expires, which may take
  months.

This plugin evaluates the rule again at each refresh. When the rule is false,
the refresh token is deleted and the request is refused with `invalid_grant`.

## What it does

At `POST /oauth2/token` with `grant_type=refresh_token`, for an RP that opted
in and has an access rule:

1. The rule is evaluated like at authorization, with the user attributes:
   - online token: the attributes of the SSO session;
   - offline token: the attributes LLNG has just read again from the user
     database (see [Limits](#limits)).
2. If the rule is true, the refresh goes on.
3. If the rule is false, the refresh token is **deleted** and the client gets
   `400 invalid_grant`. The token cannot be used again, even if the user gets
   the right back: **the user has to log in again** to get a new one. The
   refusal is written in the audit log (`ISSUER_OIDC_REFRESH_RULE_REJECTED`).

With `oidcRPMetaDataOptionsRefreshTokenRotation`, the session deleted is the
new refresh token that was just created for this request, so no session stays
in the storage. `hashedSessionStore` is supported. If the deletion fails, the
error is logged and the request is refused anyway.

`$_oidc_grant_type` is the grant the token was issued for. Hybrid and native
SSO give `authorizationcode`, so a rule that accepts only `hybrid` or
`nativesso` is false at refresh and the token is deleted.

The token is deleted whatever made the rule false, including a rule that
fails at runtime (for example a custom function whose backend is down). The
user logs in again.

An RP without an access rule is not affected.

## Installation

With `lemonldap-ng-store` (LLNG >= 2.25.0) or
[linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-refresh-rule
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add
`::Plugins::OIDCRefreshRule` to _Custom plugins_, and run
`llng-build-manager-files`.

## Configuration

Per RP, in **Manager > _OIDC Relying Parties_ > `<rp>` > _Options_ >
_Security_**:

| Parameter                          | Default | Description                                                                              |
| ---------------------------------- | ------- | ---------------------------------------------------------------------------------------- |
| `oidcRPMetaDataOptionsRefreshRule` | `0`     | Evaluate the access rule of this RP at each refresh. Loads the plugin when set on an RP. |

The rule itself is the usual _Access rule_ of the RP
(`oidcRPMetaDataOptionsRule`).

When the option is set by a `getOidcRpConfig` hook only (dynamic RPs), the
autoload rule does not see it: add `::Plugins::OIDCRefreshRule` to _Custom
plugins_.

## Writing the rule

For online tokens, write the rule on groups, or on a macro that always
returns a value, for example `typeMacro = $type // ""` and the rule
`$typeMacro eq "ok"`. Avoid a rule directly on an attribute that may be
absent from the user's entry.

A rule on `$ipAddr` stays valid for online tokens: the SSO session holds the
address of the user. As usual in LLNG, refreshing the attributes computes
`$ipAddr` and the macros again, from the current request:

- offline token: `$ipAddr` is the address of the RP, at each refresh;
- online token: after `POST /refreshsessions`, it is the address of the caller.

`$env->{REMOTE_ADDR}` is always the address of the RP. A rule on the time of
day is evaluated at the time of the refresh.

## Limits

- **Access tokens already issued stay valid** until they expire. This is the
  case of locally validated JWTs. Keep
  `oidcRPMetaDataOptionsAccessTokenExpiration` short.
- **Online tokens use the attributes of the SSO session.** A rights change in
  the user database is seen only after the session has been refreshed, with
  the core plugin _Refresh_ (`POST /refreshsessions`). That route is
  unauthenticated: the web server must restrict it (for example to the
  machine that updates the user database).
- **Offline tokens** read the user database at each refresh, so a change is
  seen at the next refresh. The user database must be one LLNG can read
  again. With `userDB` SAML, or for attributes set only at login by an
  authentication module, the rule does not see them: the refresh is refused
  and the token deleted. Do not enable the option for such RPs if they use
  offline tokens.
- `authenticationLevel` is the one of the original login for an offline
  token, and the one of the current SSO session for an online token.

## See also

- [`oidc-grant-management`](../oidc-grant-management/) — revoking a grant also
  stops its refresh tokens.
