# OIDC Resource Indicators (RFC 8707)

This plugin implements [RFC 8707 — Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707) on the LemonLDAP::NG OIDC Provider side.

It lets clients name the target Resource Server(s) on `/oauth2/authorize` and `/oauth2/token` via the `resource` parameter, evaluates per-RS scope rules against the requesting user, and binds the issued tokens (JWT `aud`, introspection response, refresh token) to the resolved RS identifier(s). The RS itself is just an OIDC RP with `oidcRPMetaDataOptionsEnableRI = 1`.

## Installation

With `lemonldap-ng-store` (LLNG ≥ 2.25.0) or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-resource-indicators
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/` into `/etc/lemonldap-ng/manager-plugins.d/`, add `::Plugins::OIDCResourceIndicators` to _Custom plugins_, and run `llng-build-manager-files`.

## Configuration

For each RP that represents an API (Resource Server), in **Manager → _OIDC Relying Parties_ → `<rp>`** :

| Parameter                             | Type     | Description                                                                                                                                                                                                                                                                             |
| ------------------------------------- | -------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oidcRPMetaDataOptionsEnableRI`       | bool     | Mark this RP as a Resource Server target                                                                                                                                                                                                                                                |
| `oidcRPMetaDataOptionsRIIdentifier`   | text     | RS identifier (audience). Defaults to `clientId` when empty                                                                                                                                                                                                                             |
| `oidcRPMetaDataOptionsRIAuthorizedRP` | text     | Configuration keys of the RPs (clients) allowed to request a token bound to this RS, separated by commas or spaces. Empty = no client (a client may always target itself)                                                                                                               |
| `oidcRPMetaDataOptionsRIScopes`       | longtext | JSON object `{"<scope>": "<description>"}`. Declares which scopes belong to this RS. Empty string = no RS scopes                                                                                                                                                                        |
| `oidcRPMetaDataOptionsRIScopeRules`   | longtext | JSON object `{"<scope>": "<perl_expression>"}`. Each rule is evaluated against `$req->sessionInfo` whenever a client targets this RS and asks for the scope. Truthy grants, falsy denies. `1` / `accept` always grants, `0` / `deny` always denies. Invalid JSON at init: rules ignored |

### Which client may target which RS

A `resource` value is bound to the token only when the RS accepts it:

- the requesting client is listed in the RS's `oidcRPMetaDataOptionsRIAuthorizedRP` (or is the RS itself). The list is empty by default, so an RS accepts no client until it names them;
- the RS's access rule (`oidcRPMetaDataOptionsRule`), when set, accepts the subject of the token. It sees the same variables as the client's own rule in core: the user session and `$_oidc_grant_type` (`authorizationcode`, `implicit`, `hybrid`), or, for `client_credentials`, the session built for the client (`$_clientId`, `$_clientConfKey`) with `$_oidc_grant_type` set to `clientcredentials`. A rule written for users must accept `clientcredentials` explicitly to let machine-to-machine clients through.

A refused `resource` is dropped, exactly like an unknown one: the token is still issued, without that audience, so the RS rejects it. The scopes it declares in `oidcRPMetaDataOptionsRIScopes` are removed from the token too, unless another RS of the request, which accepts the client, declares and grants them. The same check runs again on each refresh: an RS that stops accepting a client, or whose rule stops accepting the user, is removed from the audience of the next access tokens.

## Flow

```
Client → /oauth2/authorize?...&scope=read:users&resource=https://api.example.com
       ↓
       OP looks up the RP whose RIIdentifier == "https://api.example.com" (= the RS)
       Checks that the RS lists the client and that its access rule accepts the user
       Evaluates oidcRPMetaDataOptionsRIScopeRules{<rs>}{read:users} against the user
       If granted: binds the access token to the RS audience
       ↓
       Issues code → client exchanges → JWT access token has
         "aud": ["clientId", "https://api.example.com"]
         "scope": "read:users …"
       Introspection response carries the same audience and scope
       ↓
Client → API at https://api.example.com with Bearer <token>
       API verifies "aud" includes itself before honoring the call
```

`resource` may be repeated (multiple RS) and may also appear on the token endpoint for `client_credentials` grants and on refresh. Refresh sessions persist the resolved audiences so subsequent refreshes echo them automatically.

On a refresh, `resource` may only **narrow** the audiences of the original authorization: each value must be one of those granted at `/authorize`. A value outside them is refused with `invalid_target` (RFC 8707 §2), so a refresh token cannot reach a resource server the user never authorized.

### Pushed or signed requests

When the client pushes its request ([`oidc-par`](../oidc-par/)) or sends a `request` object or a `request_uri` (with or without [`oidc-jar`](../oidc-jar/)), `resource` is read there only, and a value in the URL is ignored. In a request object, `resource` is a string or an array of strings.

## Hook strategy

The plugin uses **only existing LLNG ≥ 2.23 hooks**, no core change required. The only subtlety is the access token _session_ (where introspection reads its data from): there is no `oidcGenerateAccessTokenSession` hook in 2.23, so we patch the AT session post-creation via `oidcGenerateTokenResponse` + `Lemonldap::NG::Common::JWT::getAccessTokenSessionId` (which handles JWT ⇒ jti and opaque ⇒ token-as-id).

| Hook                                | Role                                                                               |
| ----------------------------------- | ---------------------------------------------------------------------------------- |
| `oidcGotRequest`                    | Capture `resource` param at /authorize                                             |
| `oidcGotTokenRequest`               | Restore RS audiences from code session (auth_code) / keep refresh within the grant |
| `oidcGotClientCredentialsGrant`     | Capture and check `resource` for client_credentials                                |
| `oidcGotOnlineRefresh`              | Re-check RS audiences (and scopes when `resource` is sent) on online refresh       |
| `oidcGotOfflineRefresh`             | Same for offline refresh                                                           |
| `oidcResolveScope`                  | Filter scope list against per-RS rules                                             |
| `oidcGenerateCode`                  | Persist resolved audiences on code session                                         |
| `oidcGenerateRefreshToken`          | Persist resolved audiences on refresh session                                      |
| `oidcGenerateAccessToken`           | Add resolved audiences to JWT `aud` claim                                          |
| `oidcGenerateTokenResponse`         | Patch AT session post-creation so introspection sees the audiences                 |
| `oidcGenerateIntrospectionResponse` | Surface RS audiences in introspection response                                     |

## Origin

Ported from the LLNG core draft for [issue #3542](https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng/-/issues/3542) (branch `3542-rfc-8707`, commit `a035ea96`). The draft adds a new `oidcGenerateAccessTokenSession` hook to core; this port avoids that addition by using an existing hook + post-hoc `updateToken` (same workaround pattern as `oidc-rar`).

## See also

- [RFC 8707 — Resource Indicators for OAuth 2.0](https://www.rfc-editor.org/rfc/rfc8707)
- [`oidc-rar`](../oidc-rar/) — Rich Authorization Requests (RFC 9396)
- [`oidc-par`](../oidc-par/) — Pushed Authorization Requests (RFC 9126)
