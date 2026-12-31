# OIDC Federation - OpenID Connect Federation (Server Side)

> **Beta** — This plugin is under active development. Use with caution.

This plugin implements [OpenID Federation](https://openid.net/specs/openid-federation-1_0.html)
for LemonLDAP::NG as an OIDC Provider.

## Components

- **`Plugins/OpenIDFederation.pm`** — Main plugin: registers federation
  endpoints, hooks into OIDC metadata generation and RP resolution, handles
  federation-aware dynamic registration.
- **`Lib/OpenIDFederation.pm`** — Mouse role providing trust chain resolution,
  entity statement signing/verification, metadata policy enforcement, and
  federation JWK building.
- **`manager-overrides/federation.json`** — Manager extension adding federation
  configuration to OIDC service settings and RP metadata.

## Installation

With `lemonldap-ng-store` _(LLNG >= 2.25.0)_ or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-federation
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add `::Plugins::OpenIDFederation`
to `customPlugins`, and run `llng-build-manager-files`.

## Configuration

In the Manager, under **OpenID Connect Service > Federation**:

| Parameter                      | Default            | Description                                            |
| ------------------------------ | ------------------ | ------------------------------------------------------ |
| `oidcFederationEnabled`        | `0`                | Enable OpenID Federation support                       |
| `oidcFederationEntityId`       | _(issuer URL)_     | Federation entity identifier (defaults to OIDC issuer) |
| `oidcFederationAuthorityHints` | _(empty)_          | Space-separated list of superior entity IDs            |
| `oidcFederationSigningKey`     | `default-oidc-sig` | Key ID used for signing entity statements              |
| `oidcFederationSigningAlg`     | `RS256`            | Signing algorithm (RS256/384/512, ES256/384/512)       |
| `oidcFederationTrustAnchors`   | `{}`               | Trust anchors mapping entity IDs to their JWKS         |
| `oidcFederationFetchTimeout`   | `5`                | Timeout in seconds for one federation HTTP fetch        |
| `oidcFederationResolutionTimeout` | `15`           | Maximum wall-clock time for one trust chain resolution (`0` uses the default) |
| `oidcFederationAllowPrivateHosts` | `0`             | Allow loopback/private/link-local hosts; uses the standard LWP agent (proxy support, per-read timeout). Lab use only |
| `oidcFederationCacheTTL`       | `60`               | Trust chain cache TTL, negative results included (`0` disables) |
| `oidcFederationMaxResolutions` | `2`                | Trust chain resolutions running at the same time on one host, all portal processes together (`0` uses the default) |

> By default federation fetches use an agent based on `LWPx::ParanoidAgent`:
> loopback, private, link-local, shared and other special addresses
> (`192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4`, `168.63.129.16`) are refused
> and the connection goes to the very address that was checked, but it has **no
> proxy support** (`http_proxy` and `https_proxy` are ignored; with
> `PERL_LWP_ENV_PROXY`, fetches through a proxy are refused) and only knows IPv4
> (`A`/`CNAME` records, no IPv6 literal). Set `oidcFederationAllowPrivateHosts`
> only in a lab: it restores the standard LWP agent (proxies included) but
> removes the address filtering, and its timeout is per read.
>
> With both agents, certificates and host names are verified whatever the
> environment of the portal says; only `lwpSslOpts` can relax this.

For each OIDC RP _(dynamically filled)_:

| Parameter                                 | Default   | Description                      |
| ----------------------------------------- | --------- | -------------------------------- |
| `oidcRPMetaDataOptionsFederationEntityId` | _(empty)_ | Federation entity ID for this RP |

## Endpoints

| Endpoint                                   | Method | Description                            |
| ------------------------------------------ | ------ | -------------------------------------- |
| `/.well-known/openid-federation`           | GET    | Entity Configuration (self-signed JWT) |
| `/oauth2/federation_fetch?sub=<entity_id>` | GET    | Subordinate Statement about a subordinate |
| `/oauth2/federation_list`                  | GET    | List of subordinate entity IDs         |

The subordinates are the active RPs of the configuration that have a
`oidcRPMetaDataOptionsFederationEntityId`. Any other `sub`, including the
`client_id` of an RP, is an unknown entity (404).

Known limit: these statements have no `jwks`, which the specification requires
(section 3.1.1). A conforming peer refuses them, so the portal cannot act as a
superior yet.

## How It Works

### Entity Configuration

The `/.well-known/openid-federation` endpoint serves the provider's Entity
Configuration as a self-signed JWT (`application/entity-statement+jwt`),
containing:

- OIDC Provider metadata
- Federation entity metadata (fetch/list endpoints)
- Authority hints (pointers to superior entities)
- JWKS for signature verification

### Trust Chain Resolution

When an unknown client presents an entity ID (URL) as `client_id`, the plugin:

1. Fetches the client's Entity Configuration
2. Walks up `authority_hints` to find a path to a configured trust anchor
3. Fetches Subordinate Statements at each level
4. Replaces the metadata of the client by those that its immediate superior
   states in the Subordinate Statement, then applies the metadata policies from
   each level
5. Builds a virtual RP configuration from the resolved metadata

Every statement must link `iss` and `sub`, carry a non-expired `exp`, and
each Entity Configuration is verified with the keys its superior vouched
for; a leaf without usable `jwks` is refused. Trust anchors are verified with
the `jwks` from `oidcFederationTrustAnchors`, never with the keys they
publish themselves.

The `constraints` of the Subordinate Statements are enforced:
`max_path_length`, `naming_constraints` (on the host of every entity below the
superior, intermediates included) and `allowed_entity_types`. As the
specification asks, an unknown constraint or policy operator is ignored, but a
statement is refused if it lists in `metadata_policy_crit` an operator other
than the standard ones, or if it has a `crit` claim or header.

The operators apply in the order of the specification: `value` (`null` removes
the parameter), `add` (which creates an absent parameter), `default`, `one_of`,
`subset_of`, `superset_of`, `essential`.

Metadata policies are type-checked: `one_of`, `subset_of`, `superset_of` and
`add` operands must be arrays, a `one_of` mismatch or a missing `essential`
claim refuses the chain, and `superset_of` is a check rather than an
addition. `redirect_uris`, `response_types` and `grant_types` must be arrays
of non-empty strings before a virtual RP is built.

Each `redirect_uri` must use `https`, or `http` on the loopback address
`127.0.0.1` for native apps; any other scheme (including non-loopback
`http://`) refuses the virtual RP. Deployments that relied on plain `http`
redirect URIs for internal federated RPs must move them to `https`. A
`redirect_uri` with a space, a control character or a non-ASCII character is
refused, here and at registration.

`<`, `>`, `&`, `"`, `` ` ``, `\` and invisible characters are removed from
`client_name`, which is limited to 128 characters.

An RP of the configuration whose `oidcRPMetaDataOptionsFederationEntityId` is
the requested entity ID is never resolved, whether it is active or not: the
client must use the `client_id` of this RP.

The `client_id` and `oidcRPMetaDataOptionsFederationEntityId` of the RPs of the
configuration may hold placeholders (`%SERVERENV:...%` or a prefix of
`configPlaceHolderModules`). If one of them is unset or empty in a portal
process, even for a deactivated RP, this process cannot tell which entity the RP
is: it **refuses every new resolution and every federated registration**, and
logs an error with the name of the RP. Define the variable, or correct or delete
this RP.

The virtual RP is stored under a per-entity `confKey` derived from the
sanitised entity ID plus a 128-bit prefix of its SHA-256, so two entity IDs
that sanitise alike can no longer share an entry; an entry already owned by
another entity is never overwritten.

Entity identifiers, authority hints and fetch URLs must be `https` URLs in
printable ASCII, without query or fragment, and the `sub` parameter is encoded with
`URI->query_form`. A resolution is limited to 20 fetches, 5 authority hints
per level and a wall-clock deadline (`oidcFederationResolutionTimeout`, 15 s
by default); each response is capped at 512 KiB and must not be
compressed, neither by HTTP nor by a `zip` header in the statement, which must
use the compact serialization. Each fetch times out
after `oidcFederationFetchTimeout` (5 s by default); the total time of a fetch,
and so of a resolution, may exceed its limit by about 2 seconds, plus the time
to connect. Destinations are
filtered by `LWPx::ParanoidAgent` unless `oidcFederationAllowPrivateHosts` is
set.

Resolved chains are cached for `oidcFederationCacheTTL` seconds (60 by
default), negative results included, without outliving the chain `exp`; `0`
disables the cache.

### Limits for Anonymous Callers

Anybody can trigger a resolution, with an entity ID of their choice, and it
occupies a portal process for its whole duration. At most
`oidcFederationMaxResolutions` run at the same time on one host: when all are
taken, a new resolution is refused at once, and the user has to try again. Keep
this number well below the number of portal processes. A value which is not an
integer of 1 or more gives the default.

Each portal process keeps the RPs that it has resolved for 1 hour, or until the
end of the statements they come from if it is sooner. If all the
places are taken when it has to resolve one again, it uses its previous
resolution for up to 15 minutes more, still within the life of these statements.
This does not apply to a resolution that fails: the RP is then
refused at once.

This protects the rest of the portal, not the federation itself: a caller that
sends requests all the time can still occupy these places. An RP resolved on
the fly is then refused by every process that does not know it yet (after a
restart or a reload of the configuration, or because another process resolved
it), and by the others when the 15 minutes are over. Registered RPs are in the
configuration and need no resolution: only their registration can be refused.
Put a rate limit on `/oauth2/` in front of the portal.

The locks are files in a private directory, `oidc-federation-<uid>`, under the
`cache_root` of `localSessionStorageOptions`, or else in the temporary
directory. If it cannot be created, or if others can write in it, every
resolution is refused and an error is logged.

### Federation-Aware Registration

Federated clients register through the standard dynamic registration endpoint
with `token_endpoint_auth_method=private_key_jwt` and a `trust_chain` member.
The chain must resolve to a configured trust anchor, and
`oidcServiceAllowDynamicRegistration` must be `2` (the value that also allows
public clients). The registered client takes its `client_id` (the entity ID,
unless the administrator has set another one), redirect URIs and other options
from the policy-applied chain metadata only;
the request body is not used for them, and `redirect_uris` is required in the
chain. No client secret is issued: the client authenticates with the keys in
its Entity Configuration. The chain values also replace the request metadata
used for core validation and the 201 response.

A valid chain returns `PE_OK` and an invalid one `PE_ERROR`; the plugin never
falls back to ordinary dynamic registration. Only the fixed entry created by
federated registration is reused: an existing federated entry is merged,
even if the portal has not loaded it because of an error. A new registration:

- replaces `RedirectUris`, `DisplayName`, `IDTokenSignAlg`,
  `AccessTokenSignAlg`, `Jwks`, `FederationEntityId` and `AuthMethod` (always
  `private_key_jwt`);
- replaces `AllowOffline` if the chain states `grant_types`: `1` with
  `refresh_token`, else `0`, whatever the administrator had set;
- removes `ClientSecret` and `Public`;
- keeps all the other options, such as `ClientID` (the registration is refused if
  it is a placeholder, since the answer gives it), the access rule, the
  authentication level, PKCE or the lifetimes, as well as the exported
  variables, macros, scope rules and extra claims.

An entry that is deactivated in the Manager is refused, as well as an
entity ID that any other RP, active or not, uses as `ClientID` or
`FederationEntityId`. To exclude a member, deactivate its entry rather than
delete it, or create a deactivated one with its entity ID.

The core requires a `jwks_uri` in the registration request for
`private_key_jwt`. When the chain metadata provides one it replaces the
request value; otherwise the request must carry one (it is not used to build
the RP options). The response is a plain RFC 7591 JSON document, not the
`application/entity-statement+jwt` response of OpenID Federation §12.2; this
is a known limitation of dynamic registration.

## See Also

- [OpenID Federation 1.0](https://openid.net/specs/openid-federation-1_0.html)
- [LemonLDAP::NG Documentation](https://lemonldap-ng.org)
