# OIDC JAR — JWT-Secured Authorization Request (RFC 9101)

This plugin completes LemonLDAP::NG's built-in support of the OIDC Core
`request` and `request_uri` parameters with the full
[RFC 9101](https://www.rfc-editor.org/rfc/rfc9101) JAR profile.

## Features

- **Encrypted request objects (JWE)**: decrypts JWE-wrapped request objects
  using the OP service encryption key before the core verifies the signature.
  Compressed request objects (`zip` header) are refused, encrypted or not, as
  well as control characters in the header.
- **Hardened `request_uri` fetch**: configurable timeout, `Content-Type` check
  (`application/jwt`, `application/oauth-authz-req+jwt`), response size limit,
  and no HTTP redirect is followed: the URL must match the RP's
  `oidcRPMetaDataOptionsRequestUris` and answer with a 2xx status. Register the
  final URL (for example the `https` one after an `http` to `https`
  redirect). Loopback, private and link-local destinations are refused by
  default, as well as compressed responses (see
  [Destination of `request_uri`](#destination-of-request_uri)).
- **`Require Signed Request Object`**: per-RP option that rejects plain
  authorization requests with the RFC 9101 `request_not_supported` error.
- **RFC 9101 error codes**: emits `invalid_request_object`,
  `invalid_request_uri` and `request_not_supported` back to the RP when
  a usable `redirect_uri` is available.
- **Claim validation**: `iss`, `aud`, `exp`, `nbf`, `iat` (with per-RP
  `oidcRPMetaDataOptionsJarMaxAge`) and `jti` anti-replay cache backed by the
  OIDC session store. Configurable clock skew via `oidcJarClockSkew`.
- **Discovery metadata**: advertises
  `request_object_signing_alg_values_supported`,
  `request_object_encryption_alg_values_supported`,
  `request_object_encryption_enc_values_supported` and
  `require_signed_request_object`.

## Interaction with oidc-par

When both plugins are used, PAR must resolve the pushed request before JAR
validates it. The autoload rules of `oidc-par` use priority `40`, so PAR is
loaded before JAR (`50`). With `customPlugins`, list PAR first:

```
customPlugins => '::Plugins::OIDCPushedAuthRequest ::Plugins::OIDCJar'
```

The reverse order also works: JAR leaves
`urn:ietf:params:oauth:request_uri:` values to PAR and PAR calls JAR back on
the request it resolved, so JAR claim checks and
`RequireSignedRequestObject` still apply.

## Requirements

- LemonLDAP::NG >= 2.23.2
- Perl module `LWPx::ParanoidAgent` (Debian package
  `liblwpx-paranoidagent-perl`)

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-jar
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add `::Plugins::OIDCJar` to
`customPlugins`, and run `llng-build-manager-files`.

## Configuration

### OIDC service (global, under **OpenID Connect Service > Security**)

| Key                        | Default | Purpose                                                                         |
| -------------------------- | ------- | ------------------------------------------------------------------------------- |
| `oidcJarRequestUriTimeout` | `10`    | HTTP timeout (seconds) when fetching a `request_uri`.                           |
| `oidcJarRequestUriMaxSize` | `65536` | Max size in bytes of the body returned from a `request_uri`.                    |
| `oidcJarAllowPrivateHosts` | `0`     | Allow a `request_uri` on a loopback, private or link-local host.                |
| `oidcJarClockSkew`         | `30`    | Clock skew tolerance (seconds) for `exp`, `nbf`, `iat` checks.                  |
| `oidcJarJtiTtl`            | `600`   | Fallback TTL (seconds) of the jti replay cache when no `exp` claim is provided. |

#### Destination of `request_uri`

By default a `request_uri` is fetched with an agent based on
`LWPx::ParanoidAgent`: loopback, private, link-local, shared (RFC 6598) and
other special addresses (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`,
`168.63.129.16`) are refused, whatever `oidcRPMetaDataOptionsRequestUris` allows, and
the connection goes to the very address that was checked. This agent only knows
IPv4: IPv6 literals and hosts without an `A` record are refused.
`oidcJarRequestUriTimeout` applies to the exchange as a whole and not to each
read, but the total time may exceed it by about 2 seconds, plus the time to
connect (TLS handshake included).

This agent has no proxy support: `http_proxy` and `https_proxy` are ignored,
and with `PERL_LWP_ENV_PROXY` every fetch through a proxy is refused. If the
portal can only go out through a proxy, set both `oidcJarAllowPrivateHosts` and
the environment variable `PERL_LWP_ENV_PROXY=1`, and refuse internal
destinations on the proxy.

If a Relying Party publishes its request objects on an internal host, set
`oidcJarAllowPrivateHosts`. This restores the standard LWP agent, **without
any address filtering, for all Relying Parties**: then keep
`oidcRPMetaDataOptionsRequestUris` free of wildcards in the host part, above
all if dynamic registration is open.

`lwpSslOpts` applies in both cases, for example to trust a private CA.
Certificates and host names are verified, whatever `HTTPS_CA_FILE`,
`HTTPS_CA_DIR` or `PERL_LWP_SSL_VERIFY_HOSTNAME` say in the environment of the
portal. Setting `verify_hostname` to `0` in `lwpSslOpts` skips the host name
only (and is ignored when one of these variables is set); the certificate is
still verified unless `SSL_verify_mode` is `0` too.

`http` and `https` are the only accepted schemes.

### Relying Party

Under the RP's **Options > Security**:

- `oidcRPMetaDataOptionsRequireSignedRequestObject` — refuse plain requests.
- `oidcRPMetaDataOptionsJarMaxAge` — reject request objects older than N
  seconds based on their `iat` claim (`0` disables the check).

Under the RP's **Options > Algorithms**:

- `oidcRPMetaDataOptionsJarSigAlg` — expected JWS `alg`.
- `oidcRPMetaDataOptionsJarEncAlg` — expected JWE `alg` (key management).
- `oidcRPMetaDataOptionsJarEncEnc` — expected JWE `enc` (content encryption).

## Validation

A request object header and payload must be JSON objects. `exp`, `nbf` and
`iat` must be finite numbers; lists, objects, `NaN` and `Inf` are refused.
`jti` must be a non-empty string, non-Latin-1 characters are hashed safely,
and an empty or falsy `jti` counts as a replay.

## Status

Beta. Core LLNG already parses OIDC Core request objects; this plugin adds
the RFC 9101 hardening (encryption, URI fetch safety, claim validation,
error codes, discovery).

## License

GPL-2.0+, following LemonLDAP::NG.
