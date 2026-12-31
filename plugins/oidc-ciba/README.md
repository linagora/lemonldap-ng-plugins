# OIDC CIBA - Client-Initiated Backchannel Authentication

This plugin implements [OpenID Connect CIBA](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
for LemonLDAP::NG.

## Features

- **Backchannel authentication endpoint** (`/oauth2/bc-authorize`): accepts
  authentication requests from RPs with `login_hint`, `id_token_hint`, or
  `login_hint_token`
- **Poll and Ping delivery modes**: clients can poll the token endpoint or
  receive a ping notification when authentication completes
- **External authentication channel**: delegates user authentication to an
  external service via configurable webhook
- **CIBA callback endpoint** (`/oauth2/ciba-callback`): receives approval/denial
  from the external authentication channel
- **CIBA grant type** on the token endpoint
  (`urn:openid:params:grant-type:ciba`)
- **Direct approval** when the user is already authenticated
- **OIDC Discovery**: advertises CIBA support via the `oidcGenerateMetadata` hook

## Requirements

- LemonLDAP::NG >= 2.24.0

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-ciba
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add `::Plugins::OIDCCIBA` to
`customPlugins`, and run `llng-build-manager-files`.

## Configuration

### OIDC Service Settings

In the Manager, under **OpenID Connect Service** > **CIBA**:

| Parameter                                    | Default         | Description                                 |
| -------------------------------------------- | --------------- | ------------------------------------------- |
| `oidcServiceMetaDataCibaURI`                 | `bc-authorize`  | CIBA endpoint path                          |
| `oidcServiceMetaDataCibaCallbackURI`         | `ciba-callback` | Callback endpoint path                      |
| `oidcServiceCibaExpiration`                  | `120`           | Default auth_req_id TTL (seconds)           |
| `oidcServiceCibaMaxExpiration`               | `300`           | Maximum auth_req_id TTL (seconds)           |
| `oidcServiceCibaInterval`                    | `5`             | Minimum polling interval (seconds)          |
| `oidcServiceCibaChoice`                      |                 | `authChoiceModules` entry for `Auth = Choice` |
| `oidcServiceCibaAuthenticationChannelUrl`    |                 | External auth channel URL                   |
| `oidcServiceCibaAuthenticationChannelSecret` |                 | Secret for outgoing auth channel requests   |
| `oidcServiceCibaCallbackSecret`              |                 | Secret expected from auth channel callbacks |
| `oidcServiceCibaAuthnLevel`                  | `0`             | Authentication level of the auth channel    |

### Per-RP Settings

For each OIDC RP:

| Parameter                                       | Default | Description                         |
| ----------------------------------------------- | ------- | ----------------------------------- |
| `oidcRPMetaDataOptionsAllowCIBA`                | `0`     | Enable CIBA for this RP             |
| `oidcRPMetaDataOptionsCIBAMode`                 | `poll`  | Delivery mode: `poll` or `ping`     |
| `oidcRPMetaDataOptionsCIBANotificationEndpoint` |         | Client notification URL (ping mode) |

`id_token_hint` is accepted only when the RP's
`oidcRPMetaDataOptionsUserIDAttr` (or `whatToTrace` when unset) is the local
login attribute and is not an RP macro. Other configurations get
`invalid_request`, because the `sub` cannot be mapped back to a login safely.

## Validation

Callback bodies must be JSON objects: an array or string is refused with
`400 invalid_request`, as is a non-string `auth_req_id`. Hint payloads
(`login_hint_token`, `id_token_hint`) must also be JSON objects.

The login resolved from a hint is matched against `userControl` before any
UserDB lookup, exactly as the core does for an interactive login: a value the
pattern rejects never reaches the backend filter. For this to be safe
`userControl` **must stay anchored** (the default `^[\w\.\-@]+$` is): an
unanchored custom pattern such as `[\w.@-]+` matches any substring and would
let a crafted `login_hint` carrying filter metacharacters through, re-opening
the injection path this check closes (GHSA-gjp9).

Only the exact `openid` token satisfies the required scope: `-openid` and
`my-openid` do not. A callback `auth_time` is kept only when it is a
non-negative integer that is not in the future; anything else falls back to
the current time.

The per-RP access rule (`oidcRPMetaDataOptionsRule`) is evaluated once the
user is known, and again when the tokens are issued, with
`_oidc_grant_type => 'ciba'`. The issuer-wide rule
(`issuerDBOpenIDConnectRule`) is evaluated at the same moments, just before.
The requested scope goes through `getScope`, so
`oidcRPMetaDataScopeRules`, `oidcServiceAllowOnlyDeclaredScopes` and the
`oidcResolveScope` hooks apply. Public clients
(`oidcRPMetaDataOptionsPublic`) are refused on both backchannel routes.

The authentication level required by the RP
(`oidcRPMetaDataOptionsAuthnLevel`, or `defaultAuthnLevel`) is enforced, else
the request gets `access_denied`. Direct approval compares it with the level of
the user's session. With the external channel, the level is the one you declare
in `oidcServiceCibaAuthnLevel` (the callback cannot choose it): it is checked
before the device is notified and again when the tokens are issued. It is also
the `$authenticationLevel` seen by the access rule and the scope rules, and sets
the `acr` of the ID token. Unset, it is `0`: any RP requiring a level refuses the external
channel.

`acr_values` can raise the required level, never lower it: the first value
known in `oidcServiceMetaDataAuthnContext` gives the requested level (unknown
values are ignored), and the higher of this and the RP level applies, even if
the RP requires none. On the external channel, the value of the backchannel
request is kept and checked again when the tokens are issued.

The level is recorded when the user approves: lowering the parameter afterwards
does not affect that request, raising the level the RP requires does. Macros and
groups are computed before the channel level is known and do not see it. An RP
level written as an expression on `$ip` or `$ENV{...}` sees the request of the
RP server, not the user's device. Refresh tokens already issued are not checked
again.

## Tokens

Refresh tokens follow the rules of the authorization code grant of the core:

- **offline**: `offline_access` was requested and the RP allows it
  (`oidcRPMetaDataOptionsAllowOffline`). The token does not depend on the SSO
  session. On the direct route, where no consent is displayed,
  `oidcRPMetaDataOptionsBypassConsent` is needed too; with the external channel,
  the scope is sent to it and the user approves it there.
- **online**: otherwise, if the RP has `oidcRPMetaDataOptionsRefreshToken`. The
  token stops working with the SSO session: the user's one on the direct route,
  the one created at the approval with the external channel.

`offline_access` is never part of the scope of the tokens. The hook
`oidcGenerateRefreshToken` is called; if it fails, the request gets
`server_error`.

The first decision received for an `auth_req_id` is final: later callbacks are
refused. An approved request gives tokens once: it is consumed before they are
issued, so a poll that fails afterwards cannot be retried and the client must
send a new request. This holds for simultaneous requests with the `File`,
`Apache::Session::Browseable::Redis`, SQL (`id` must be the primary key) and
LDAP session backends. The other ones, such as REST or SOAP, may let
simultaneous polls through. If the session storage fails while a decision is
being recorded, the callback gets `server_error` and cannot be sent again: the
request stays pending until it expires, and the client must send a new one.

## How It Works

1. **RP sends POST to `/oauth2/bc-authorize`** with client auth + user hint
2. **LLNG notifies** the external authentication channel (webhook)
3. **External channel** authenticates the user and calls back `/oauth2/ciba-callback`
4. **RP polls** `/oauth2/token` with `grant_type=urn:openid:params:grant-type:ciba`
   (or receives a ping notification)
5. **LLNG issues tokens** when the user has approved

## See Also

- [OIDC CIBA specification](https://openid.net/specs/openid-client-initiated-backchannel-authentication-core-1_0.html)
