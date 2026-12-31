# OIDC PAR - Pushed Authorization Requests (RFC 9126)

This plugin implements [RFC 9126 - OAuth 2.0 Pushed Authorization Requests](https://www.rfc-editor.org/rfc/rfc9126)
for LemonLDAP::NG, both as OIDC Provider and OIDC Client.

## Components

- **`OIDCPushedAuthRequest.pm`** — Provider-side: accepts pushed authorization
  request parameters from RPs, stores them in a session, and returns a
  `request_uri`. Also resolves `request_uri` on the authorization endpoint and
  advertises the PAR endpoint in OIDC discovery via the `oidcGenerateMetadata` hook.
- **`OIDCPushedAuthRequestClient.pm`** — Client-side: pushes authorization
  parameters to a remote OP's PAR endpoint before redirecting the user,
  replacing all query parameters with `client_id` and `request_uri`.
- **`manager-overrides/par.json`** — Manager extension adding PAR configuration
  to OIDC service, RP metadata, and OP metadata.

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-par
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add
`::Plugins::OIDCPushedAuthRequest, ::Plugins::OIDCPushedAuthRequestClient`
to `customPlugins`, and run `llng-build-manager-files`.

## Interaction with oidc-jar

When both plugins are used, PAR must resolve the pushed request before JAR
validates it. The autoload rules of this plugin use priority `40`, so PAR is
loaded before JAR (`50`). With `customPlugins`, list PAR first:

```
customPlugins => '::Plugins::OIDCPushedAuthRequest ::Plugins::OIDCJar'
```

The reverse order also works: JAR leaves
`urn:ietf:params:oauth:request_uri:` values to PAR and PAR calls JAR back on
the request it resolved.

## Configuration

### As OIDC Provider (IDP)

In the Manager, under **OpenID Connect Service**:

| Parameter                          | Default | Description                    |
| ---------------------------------- | ------- | ------------------------------ |
| `oidcServiceMetaDataPushedAuthURI` | `par`   | PAR endpoint path              |
| `oidcServicePushedAuthExpiration`  | `60`    | PAR request_uri TTL in seconds |

For each OIDC RP:

| Parameter                  | Default  | Description                                    |
| -------------------------- | -------- | ---------------------------------------------- |
| `oidcRPMetaDataOptionsPAR` | disabled | PAR mode: `disabled`, `allowed`, or `required` |

When set to `required`, the RP **must** use PAR: only a `request_uri` issued by
this PAR endpoint to this RP is accepted. A plain request, a `request` object
sent directly, or a `request_uri` registered in
`oidcRPMetaDataOptionsRequestUris` are refused.

### As OIDC Client (SP)

For each remote OP:

| Parameter                     | Default  | Description                                                    |
| ----------------------------- | -------- | -------------------------------------------------------------- |
| `oidcOPMetaDataOptionsUsePAR` | Disabled | `Disabled`, `Allowed` (use if OP advertises it), or `Required` |

The client automatically reads `pushed_authorization_request_endpoint` from
the OP's discovery document.

## How It Works

1. **RP sends POST to `/oauth2/par`** with all authorization parameters +
   client authentication
2. **LLNG validates** the request, stores parameters in a short-lived session,
   and returns `{ "request_uri": "urn:ietf:params:oauth:request_uri:<id>", "expires_in": 60 }`
3. **RP redirects** user to `/oauth2/authorize?client_id=...&request_uri=urn:...`
4. **LLNG resolves** the `request_uri`, loads the stored parameters and
   proceeds with the normal authorization flow. The session is deleted once
   the authorization response is produced (code, implicit/hybrid tokens, or
   refused consent; the other errors leave it until it expires), so a
   consent form that posts the `request_uri` again can complete; it
   remains single-use after that. Give `oidcServicePushedAuthExpiration`
   enough time to cover the consent screen: the session must still exist when
   the form is submitted.

### Which parameters count

- Every pushed parameter is kept, including those defined by other plugins or
  by later versions of LLNG (`claims`, `dpop_jkt`, ...). Client credentials
  (`client_secret`, `client_assertion`...) and names starting with `_` are not.
- On `/oauth2/authorize`, only the pushed parameters are used: anything added
  to the URL next to `client_id` and `request_uri` is ignored.
- A pushed request holding a `request_uri`, or the same parameter twice
  (`resource` excepted), is refused with `invalid_request`.

## Security Benefits

- Authorization parameters are never exposed in browser URL bars or referrer headers
- Enables confidential client authentication at the authorization step
- Single-use request URIs prevent replay attacks
- Short TTL limits the window for stolen request URIs

## See Also

- [RFC 9126 - OAuth 2.0 Pushed Authorization Requests](https://www.rfc-editor.org/rfc/rfc9126)
- [RFC 9126 in OIDC Security Best Practices](https://openid.net/specs/openid-connect-core-1_0.html)
