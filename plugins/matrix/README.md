# Matrix Token Exchange

This plugin allows a Matrix client to exchange its Matrix `access_token` to
get a LLNG `access_token`.

## Files

- `lib/Lemonldap/NG/Portal/Plugins/MatrixTokenExchange.pm` — Portal plugin
- `lib/Lemonldap/NG/Common/Matrix.pm` — Matrix library (server resolution + token validation)
- `manager-overrides/matrix.json` — Manager extension (attribute, ctree, translations)
- `plugin.json` — Plugin metadata

## Use case

Even if Matrix can be connected to [Lemonldap::NG](https://lemonldap-ng.org)
via [OpenID-Connect](https://lemonldap-ng.org/documentation/latest/applications/matrix.html),
the Matrix server uses federation just to authorize the client to access to an account _(it create it on the fly if needed)_,
then it losts the link with LLNG _(except for [Back-Channel-Logout](https://openid.net/specs/openid-connect-backchannel-1_0.html))_.

Thus if you develop a Matrix client that needs to access to another OIDC resource server of your SSO space,
you need to have a valid `access_token`. This is the goal of this plugin.

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```
sudo lemonldap-ng-store install matrix-token-exchange
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/` into `/etc/lemonldap-ng/manager-plugins.d/`, add `::Plugins::MatrixTokenExchange` to `customPlugins`, and run `llng-build-manager-files`.

## How to use it

This plugin uses the same logic as [LLNG OpenID Connect Token Exchange](https://lemonldap-ng.org/documentation/latest/oidctokenexchange)
but with Matrix `access_token`. You just have to authorize a list of [Matrix servers][^1] by setting them in
`oidcRPMetaDataOptionsTokenXAuthorizedMatrix` _(space separated)_ in each OICD Relying Party
that allows this exchange. Then the software client just have to exchange its
Matrix "federation token" using "token" endpoint. Example with [curl](https://manpages.debian.org/unstable/curl/curl.1.en.html):

### 1. First get a [federation token](https://spec.matrix.org/v1.14/client-server-api/#openid)

```Shell
$ curl -XPOST -d '{}' https://matrix-server.domain.tld/_matrix/client/v3/user/@user:domain.tld/openid/request_token
```

Response looks like:

```json
{
  "access_token": "SomeT0kenHere",
  "expires_in": 3600,
  "matrix_server_name": "domain.tld",
  "token_type": "Bearer"
}
```

### 2. use it to get the access*token to access to the OIDC Relying Party "rpid" *(which has `domain.tld` inside its `oidcRPMetaDataOptionsTokenXAuthorizedMatrix` list)\_

```Shell
$ curl -XPOST \
--data-urlencode 'grant_type=urn:ietf:params:oauth:grant-type:token-exchange' \
--basic -u 'rpid:password' \
--data-urlencode 'subject_token=SomeT0kenHere' \
--data-urlencode 'subject_issuer=domain.tld' \
--data-urlencode 'scope=openid profile email' \
--data-urlencode 'audience=rpid' \
https://lemon-portal.domain.tld/oauth2/token
```

The client authenticates with its secret (`--basic -u 'client_id:password'`): Matrix OpenID tokens are handed to widgets and integration managers, so the exchange is refused for public Relying Parties. A Relying Party can only get tokens for another one listed as audience if that one lists it in `oidcRPMetaDataOptionsTokenXAuthorizedRP`, as for [LLNG token exchange](https://lemonldap-ng.org/documentation/latest/oidctokenexchange).

The user is looked up by the localpart of its Matrix ID (`user` for `@user:domain.tld`), so only list Matrix servers whose users share the `uid` namespace of your user database: any listed server can reach every `uid`.

If one of the authorized Matrix servers is internal, also set `oidcRPMetaDataOptionsTokenXMatrixInternalHosts` on that Relying Party: the paranoid agent blocks internal addresses for every server, listed or not (see Security below).

### Access rule and scopes of the target

The access rule (`oidcRPMetaDataOptionsRule`) and the scope rules of the target Relying Party apply to the exchange, with every supported version of LLNG: a user refused by the rule gets no token (`invalid_target`, or `invalid_request` without `audience`), and a request for which no scope is left gets `invalid_scope`. The refresh token has the same reduced scope.

The exchange always creates an offline refresh token, so the target must allow offline access (`oidcRPMetaDataOptionsAllowOffline`), else the request is refused (`invalid_grant`). A refused exchange returns no refresh token.

The request must be unambiguous, whatever the version of LLNG. It is refused (`invalid_request`) if a parameter other than `audience` and `resource` is repeated, in the query string or in the body, if its `client_id` is not the one of the client that authenticated, or if `scope` contains anything but ASCII. `client_id` may be omitted when the client authenticates with `Authorization: Basic`. LLNG older than 2.24 ignores `resource`: the token is for the `audience`, or for the caller.

Nobody logs in on the portal during an exchange. The rules therefore see the user as read from the user database, with its groups and macros, but nothing that only exists in an SSO session, like what a second factor adds. `$authenticationLevel` is the level of the authentication module of the portal, not of the login on the Matrix server, so do not rely on it here. As in the token exchange of LLNG, neither the authentication level required by the Relying Party (`oidcRPMetaDataOptionsAuthnLevel`) nor the user consent is checked. In a rule, `$_oidc_grant_type` is `tokenexchange`: `$_oidc_grant_type ne "tokenexchange"` refuses all exchanges.

### Upgrading from 0.6.x

- A Relying Party with an empty `oidcRPMetaDataOptionsTokenXAuthorizedMatrix` now accepts no Matrix server, even for itself.
- Public Relying Parties can no longer be the target of a Matrix token exchange.
- An exchange towards another Relying Party needs the caller in its `oidcRPMetaDataOptionsTokenXAuthorizedRP`.

### Upgrading from 0.7.x

- Every listed Matrix server now goes through `LWPx::ParanoidAgent`. Private CAs still work through `lwpSslOpts`, but `LWPx::ParanoidAgent` does not use `lwpOpts`/HTTP proxies: a portal that can only reach Matrix through a proxy will no longer reach listed servers. `paranoid_proxy` is a possible follow-up. An internal server must now be listed in `oidcRPMetaDataOptionsTokenXMatrixInternalHosts`; this allowlist is ignored for servers accepted through `*`.
- With LLNG older than 2.24, the access rule and the scope rules of the target now apply, see [above](#access-rule-and-scopes-of-the-target).
- A Matrix server found by an SRV record must present a certificate for its Matrix name, see [below](#name-of-the-certificate).

### User lookup

By default, `@user:domain.tld` is looked up as `user`. When users of several Matrix servers share the same user database, set `oidcRPMetaDataOptionsTokenXMatrixUser` to `mail` on the Relying Party: `@user:domain.tld` is then looked up as `user@domain.tld`, so your `LDAPFilter` must also match the mail attribute. Matrix servers are then only accepted under a plain domain name, without port or IP address. `LDAPFilter` is shared by every Relying Party and by the login form: a Relying Party still in localpart mode then also matches mail addresses, which is safe because a localpart never contains `@`.

With `mail`, the authorized list may be `*`: any Matrix server is accepted, and each one only reaches the users whose address is on its own domain. This is only safe when, for every mail domain of your user database, the Matrix server of that domain is run by whoever runs its mailboxes: a public Matrix server with open registration on `domain.tld` would get tokens for every `user@domain.tld`. `*` is ignored when the lookup is by localpart.

Every Matrix server, whether explicitly listed or accepted through `*`, is chosen by the caller, and so are the hosts its `.well-known`, SRV records and redirects point to. All these requests go through [LWPx::ParanoidAgent](https://metacpan.org/pod/LWPx::ParanoidAgent), in a variant private to this plugin, which refuses loopback, private, link-local, shared (RFC 6598) and other special (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `168.63.129.16`) IPv4 addresses after DNS resolution, connects to the very address that was checked, and does not use IPv6 at all. Certificates and host names are verified whatever the environment of the portal says; only `lwpSslOpts` can relax this. Listing a server is therefore not a way to reach an internal address. Answers larger than 64 KiB or compressed are not read: such a `.well-known` counts as missing, and such a token validation as refused. The timeout (`timeout` of `lwpOpts`, 10 seconds by default) applies to each request as a whole; the total time may exceed it by about 2 seconds, plus the time to connect.

These requests never use a proxy: `http_proxy` and `https_proxy` are ignored, and with `PERL_LWP_ENV_PROXY` a request that would go through a proxy is refused. There is no option to change this: the portal needs a direct access to the Matrix servers, on port 443 and on their federation port (often 8448).

#### Name of the certificate

As the specification requires, the certificate must match a name that the DNS cannot change:

| Server found by                          | Name in the certificate     |
| ---------------------------------------- | --------------------------- |
| Name with a port, or IP address          | this name or address        |
| `.well-known` file                       | the host set in `m.server`  |
| SRV record of the Matrix server          | the Matrix server name      |
| SRV record of the host set in `m.server` | the host set in `m.server`  |

An SRV record only tells where to connect: a certificate for its target is not enough. Redirects from `https` to `http` are never followed, nor any redirect of the token validation by a server found through an SRV record.

#### Internal servers

When a Relying Party must reach an internal Matrix server on purpose, set `oidcRPMetaDataOptionsTokenXMatrixInternalHosts` on that Relying Party to a comma-separated list of the internal hostnames or IPv4 addresses that may resolve to private addresses. Hostnames are resolved to their A records when the exchange runs, and both the name and its addresses are passed to the paranoid agent's allowlist. The option is ignored for servers accepted through `*`, because the caller chooses those; it is empty by default. Leave it empty unless you really need an internal target, and only list hosts you control. Each exchange still costs the portal a few DNS lookups and up to two HTTPS requests towards a domain the caller picks, so rate limit the token endpoint if it is reachable by untrusted clients.

## Prerequisites

- LLNG version 2.20.0 or later
- Perl modules: `Net::DNS`, `Regexp::Common`, `LWPx::ParanoidAgent`

[^1]:
    In [Matrix specs](https://spec.matrix.org/latest/), a "Matrix server" is the domain part of a Matrix address, not the hostname of the server.
    This plugin follows the [specification](https://spec.matrix.org/v1.14/server-server-api/#server-discovery) to find the server.
