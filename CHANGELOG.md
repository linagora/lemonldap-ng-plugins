# Changelog

## v0.8.1 - 2027-01-02

Update Open-Bastion plugins to 0.8.1-beta1

## v0.8.0 - 2026-12-31

Touched plugins bumped to **0.8.0** in lockstep (`reports` to 1.0.4). Security
release: many components now refuse input they used to accept. **Read
[UPGRADING.md](UPGRADING.md#v080) before deploying.**

### General

- **LLNG 2.24.0 is now the minimum version** of the 17 plugins that required
  2.23.2: json-file, krb-provisioning, ldap-rest, oidc-acr-claims, oidc-ciba,
  oidc-federation, oidc-global-scopes, oidc-grant-management, oidc-id-jag,
  oidc-jar, oidc-jarm, oidc-par, oidc-rar, oidc-refresh-rule,
  oidc-resource-indicators, oidc-scope-applications, pacc. CI now tests them on
  2.24.0 and on the development version.

### twake

- **Application accounts use the system CSPRNG**: passwords, account suffixes
  and `{SSHA}` salts (now 8 bytes) are drawn from `Crypt::URandom`, a new
  dependency, instead of Perl's `rand()`. The password format is unchanged.
  **Passwords issued by earlier versions should be renewed**, see
  [UPGRADING.md](UPGRADING.md#v080).
- **Anti-CSRF token checked**: `POST /deviceaccounts/add` and
  `/deviceaccounts/del` with the session cookie require the token of the page,
  now bound to the session. The admin token API is unchanged. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- **Session of another user**: accounts can't be created nor deleted with
  Impersonation or ContextSwitching in progress, even after a refresh of the
  session.
- **Limit of 5 accounts** enforced with parallel requests: the accounts are
  counted again once the new one is written. Simultaneous requests may all be
  refused near the limit.
- **Outlook entry (`uid=<mail>`) kept consistent with the accounts**, also with
  parallel requests: the update is tried again when it fails. If it still fails,
  the request returns an error: a new account is not kept, and an account to
  delete stays in place. Before, a deleted account could leave its password
  valid in this entry, and a new password could be missing there. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- The admin token API works with the development version of LLNG 3.0
  when Choice is not used.

### krb-provisioning

- **Principal always read from the user entry**: `krbPrincipalAttribute` now
  defaults to `uid`, and the typed login is never used, neither at login nor
  after a password change. Without the attribute, the user is not provisioned
  and a warning is logged. **Check [UPGRADING.md](UPGRADING.md#v080)
  before deploying.**
- **Backends allowed to provision**: with Choice or Combination, only the
  backends listed in the new `krbProvisioningBackends` provision. Nothing is
  provisioned while the list is empty.
- **Provisioning after a password change** now requires a single backend. With
  Choice or Combination, the key follows at the next password login. The same
  goes for a change that the directory forces at login.
  In the password tab, the principal is the one recorded at login in the session:
  nothing is provisioned from a session already open before the update, from the
  session of another user (Impersonation, ContextSwitching), or if a refresh has
  moved the session to another entry.
- **Attributes with several values are refused**, and only the exported variable
  is read, no longer the LDAP attribute of the same name.
- **Password verified in the same request**: the plugin only provisions after a
  successful authentication by a module based on the login form. `Proxy` is
  excluded when `proxyAuthServiceImpersonation` is set.

### oidc-ciba

- **Required authentication level enforced**: the level set on the RP
  (`oidcRPMetaDataOptionsAuthnLevel`, or `defaultAuthnLevel`) applies to direct
  approval and to the external channel, whose level is declared in the new
  `oidcServiceCibaAuthnLevel`. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- **`acr_values` enforced**: a mapped value raises the required level, on both
  paths and again at issuance; it never lowers it (#282).
- **Issuer-wide rule applied**: `issuerDBOpenIDConnectRule` is evaluated on
  both paths and again at issuance, as on `/oauth2/authorize`.
- **Logs**: SSO session ids and `auth_req_id` are no longer written in
  cleartext by the plugin (#283). An `auth_req_id` with non-ASCII characters
  is now reported as unknown instead of failing with a server error.
- **An approved request gives tokens once**, even to simultaneous polls: it is
  consumed before the tokens are issued.
- **The decision of the user is final**: a poll received at the same time can no
  longer erase it, and only the first callback counts.
- **Refresh tokens follow the rules of the core**: they depend on the SSO
  session, unless `offline_access` was requested and is allowed for the RP.
  **Check [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- `offline_access` is no longer in the scope of the tokens, access tokens
  issued by direct approval are tied to the SSO session, and the
  `oidcGenerateRefreshToken` hook is called.
- A `login_hint` or an `auth_req_id` can no longer forge log lines.

### oidc-grant-management

- **A revoked grant stops all its tokens**: authorization codes, refresh tokens
  and any subject token of a token exchange (internal, Native SSO, ID-JAG) are
  refused with `invalid_grant` once the grant is revoked or expired. Only the
  refresh was checked before. Introspection answers `active: false`.
- **Exchanged tokens stay in the grant**, even when they are issued to another
  client, and are refused with it. The grant is now recorded on opaque access
  tokens and on the `device_secret`, and ID tokens have a new `grant_id` claim.
- A revocation is seen at once by the other nodes: grants are no longer read
  from the local cache.
- **`replace` without `authorization_details`** now removes those of the grant
  (#285).
- Non-ASCII characters in the `authorization_details` of a grant are kept, with
  every session backend.
- Values received from the clients can no longer forge log lines.

### oidc-id-jag

- **Simultaneous presentations of an assertion** give a single access token.
- The README now says that `resource` does not restrict the access token when an
  assertion is consumed, and a notice is logged in that case (#286).
- Non-ASCII characters in the `authorization_details` of an assertion are kept
  when it is consumed.
- A request whose scopes are all refused gets `invalid_scope`, instead of an
  assertion without scope.
- Values received from the clients can no longer forge log lines.

### oidc-jar

- **`request_uri` destination filtered**: the download goes through
  `LWPx::ParanoidAgent` (new dependency), which refuses loopback, private,
  link-local, shared and other special addresses, and connects to the address
  that was checked. The new `oidcJarAllowPrivateHosts` restores
  the previous agent. **Check [UPGRADING.md](UPGRADING.md#v080) before
  deploying.**
- Only `http` and `https` are accepted, and `lwpSslOpts` now applies.
- Compressed request objects (`zip` header) are refused, in `request` and
  `request_uri`, encrypted or not, as well as control characters in their
  header.
- **Only the signed parameters count** (RFC 9101 section 6.3): the parameters of
  the URL that are not in the request object are ignored, instead of being
  merged with it, whatever the plugin order. **Clients that sign only a part of
  their request must be fixed first**, see
  [UPGRADING.md](UPGRADING.md#v080).
- **`jti` with a consent or a new authentication**: such a request no longer
  fails with a replay error when the portal resumes it. The `jti` remains
  single-use, also for simultaneous requests, and a refused consent uses it.

### oidc-par

- **Only the pushed parameters count** (RFC 9126 section 4): every parameter of
  the pushed request is kept, `claims`, `resource` and `dpop_jkt` included, and
  everything added to the URL is ignored. The list of known parameters is gone.
- **`required` means pushed**: only a `request_uri` issued by the PAR endpoint
  to this client is accepted. A registered `https` `request_uri` or a `request`
  object sent directly no longer satisfies it.
- A pushed `request_uri` and repeated parameters (`resource` excepted) are
  refused with `invalid_request`. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- **Single use enforced for simultaneous requests**: two uses of a `request_uri`
  at the same time no longer give two codes. A refused consent uses it too.

### oidc-jarm

- **Unsigned responses refused** (client side): when the response mode of the OP
  is a JARM one, a response without `response` is refused, errors included, and
  the parameters next to a signed response are ignored (#287).

### oidc-rar

- Non-ASCII `authorization_details` are no longer encoded twice with
  LLNG 2.24.0 and the File session backend.

### oidc-resource-indicators

- The scope rules of the Resource Servers apply to every authorization request,
  whatever its other parameters.
- `resource` is no longer lost when the user logs in and then sees the consent
  form.

### oidc-rar, oidc-resource-indicators, oidc-grant-management

- `authorization_details`, `resource`, `grant_management_action` and `grant_id`
  are read from the request object or the pushed request when there is one, and
  a value added to the URL is ignored. This works with or without `oidc-par` and
  `oidc-jar`, in any order.

### oidc-jarm, oidc-par, oidc-rar, oidc-resource-indicators

- **Logs**: the values sent by a client, or by a remote provider, are cut to 200
  characters and their control characters replaced, so that they cannot forge
  log lines.

### oidc-refresh-rule (new)

- **Access rule checked at refresh**: with `oidcRPMetaDataOptionsRefreshRule`,
  a refresh token is refused (`invalid_grant`) and deleted when the RP rule is
  false. See the [README](plugins/oidc-refresh-rule/README.md).

### oidc-federation

- Compressed responses are refused, so that the 512 KiB limit applies to what
  is really held in memory. Statements with a `zip` header or in JSON
  serialization are refused too.
- Connections go to the address that was checked, never to another one of the
  same name.
- Certificates and host names are verified whatever the environment says.
- `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4` and `168.63.129.16` are
  refused too.
- Remote content is truncated and stripped of control characters in the logs,
  and entity identifiers must be printable ASCII.
- The fetch agent no longer writes in `lwpOpts` and `lwpSslOpts`, which other
  agents of the portal use.
- **A federated registration no longer reactivates an RP**: it is refused if
  the RP is deactivated in the Manager, or if any other RP of the configuration,
  active or not, uses this entity ID. An RP that the portal did not load, for
  example because its rule does not compile, keeps its access rule and its
  other options. **Check [UPGRADING.md](UPGRADING.md#v080) before
  deploying.**
- Registering again an RP that has macros or scope rules works, and keeps them.
  A `client_id` set by the administrator is kept too; if it is a placeholder,
  the registration is refused. The
  [README](plugins/oidc-federation/README.md#federation-aware-registration)
  lists what a new registration replaces.
- **An RP that declares an entity ID is never doubled**: when an RP of the
  configuration has this `oidcRPMetaDataOptionsFederationEntityId`, active or
  not, the entity ID is no longer resolved into a second RP without access rule.
- **Simultaneous resolutions limited**: the new `oidcFederationMaxResolutions`
  (2 by default) limits the trust chain resolutions running at the same time on
  one host, all processes together. When they are all taken, an RP that a
  process already knows is kept for up to 15 minutes after its usual hour.
- An RP resolved on the fly is no longer kept after the end of the statements it
  comes from.
- A failed resolution is tried again after `oidcFederationCacheTTL`. Before,
  the process that met it refused the client until the next reload.
- **`constraints` enforced**: `max_path_length`, `naming_constraints` and
  `allowed_entity_types`. A statement with a critical element that the plugin
  does not know (`metadata_policy_crit`, `crit`) is refused, as well as a
  malformed policy.
- **Metadata stated by the immediate superior** replace those of the RP, before
  the policies.
- **Metadata policies**: `add` creates a parameter that is absent and applies
  before `default` and the checks, and a `null` `value` removes the parameter,
  as specified. Some federations were refused because of this.
- A `redirect_uri` with a space, a control character or a non-ASCII character
  is refused, at registration too: the portal took it as several URIs.
- Markup and invisible characters are removed from `client_name`, and
  configuration placeholders are refused at registration.
- `federation_fetch` only answers for the entity IDs given by
  `federation_list`, no longer for the `client_id` of any RP. Neither publishes
  the RPs that the portal resolved by itself any more.

### matrix

- Answers of Matrix servers are limited to 64 KiB and must not be compressed.
  A `.well-known` that breaks these rules counts as missing.
- Connections go to the address that was checked, never to another one of the
  same name.
- Certificates and host names are verified whatever the environment says.
- `192.0.0.0/24`, `198.18.0.0/15`, `240.0.0.0/4` and `168.63.129.16` are
  refused too, unless listed in
  `oidcRPMetaDataOptionsTokenXMatrixInternalHosts`.
- Remote content is truncated and stripped of control characters in the logs.
- A redirect to an URL without host is refused instead of failing with an
  exception.
- **Access rule and scope rules of the target applied** with LLNG older than
  2.24, which issued the tokens without them; LLNG 2.24 and later already do
  it. A refused user gets `invalid_target` or `invalid_request`, and a request
  left without any scope gets `invalid_scope`. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.**
- **Ambiguous requests refused** (`invalid_request`), with any LLNG: a repeated
  parameter other than `audience` and `resource`, a `client_id` that is not the
  one of the authenticated client, or a `scope` with non-ASCII characters.
- **No refresh token with a refusal**: with LLNG older than 2.24, an exchange
  refused after the rules (offline access not allowed, refusal by another
  plugin) still returned a stored refresh token. It is no longer created, or it
  is removed. With rotation enabled on the target, an accepted exchange returned
  a refresh token that did not work: it now does, and the first refresh rotates
  it.
- **Certificate of the Matrix name required behind an SRV record**: the target
  of the record is only used as the address to connect to. The `Host` header
  and the SNI are the Matrix name too. Before, a certificate for the SRV target
  was accepted, so a forged DNS answer could designate another server.
- **Redirects**: `https` to `http` is refused whatever the version of LWP, and
  a server found by an SRV record can no longer redirect the token validation.
- No SNI is sent any more when the server is an IP address.
- `Lemonldap::NG::Common::Matrix`: in list context, `serverResolve` returns the
  URL of the SRV target as a second value, to be given to
  `validateMatrixToken`. The first value now always holds the name to
  authenticate.

### pacc

- **Strict mode**: a native `client_name` holding `&` is refused too.

### captchetat

- A malformed `token` is refused before being searched and is no longer written
  in the logs.

### reports

- The browser detection of `/reports/apps` and `/reports/browsers` takes less
  time on unusual User-Agents. The reports are unchanged.

### store

- **Content of JSON manager overrides checked**, at install time and by
  `linagora-llng-build-manager-files`: names, constants, texts and `test` /
  `keyTest` regexps are only accepted in a form that does not become code in the
  files generated from them, nor breaks these files. This does not make an
  override harmless: it can still set default values of the configuration,
  including those that name modules or hold expressions. **Check
  [UPGRADING.md](UPGRADING.md#v080) before deploying.** See
  [CONTRIBUTING.md](CONTRIBUTING.md#what-a-json-override-may-hold).

### new-manager (removed)

- LLNG 2.24 ships the new manager interface, so this backport to LLNG 2.23 is no
  longer provided. **Remove it before upgrading to LLNG 2.24**, see
  [UPGRADING.md](UPGRADING.md#v080).

## v0.7.5 - 2026-12-05

Touched plugins bumped to **0.7.5** in lockstep. Security release from the
draft GHSA advisories — several components now refuse input they used to
accept; **check [UPGRADING.md](UPGRADING.md#v075) before deploying**.

- **oidc-ciba**, **oidc-id-jag**: the login from a `login_hint` / mapped
  subject is matched against `userControl` before any backend lookup, closing
  an LDAP filter-injection path (GHSA-gjp9).
- **oidc-federation**: a federated `redirect_uri` must be `https` (or `http`
  on loopback), and the per-entity `confKey` is injective; a legacy federated
  entry is no longer a self-conflict (GHSA-f952, GHSA-55pg).
- **oidc-resource-indicators**: RS scope rules are evaluated on online refresh
  and for client-credentials, fixing a regression that stripped them
  (GHSA-7gwf, GHSA-f9fr).
- **oidc-grant-management**: revoking a grant now also stops its refresh
  tokens — the next refresh gets `invalid_grant` (GHSA-4q83).
- **oidc-global-scopes**: a global-scope claim an RP does not export is
  formatted per request, not written into the shared RP map (GHSA-pj8g).
- **matrix**: the Matrix localpart is validated and the token-exchange client
  must be confidential (GHSA-7pf3, GHSA-x42c).
- **krb-provisioning**: the principal is read from the resolved user entry,
  not the typed login; `krbPrincipalAttribute` must be exported (GHSA-rjgx).
- **pacc**: strict mode also refuses a native `client_name` carrying markup
  (GHSA-7xh8).
- **new-manager**: explorer query node values are URL-encoded, `*` included
  (GHSA-gr7j).
- **store**: the installer enforces the archive layout, refuses a `.pm`
  manager component from a store, and binds an install to the requested
  plugin name and version (GHSA-wqq5, GHSA-xgmj).
- **open-bastion-plugins-autoconfig**: never enables implicit/hybrid flows and
  follows `pamAccessRp` everywhere (GHSA-fh2m, GHSA-pqxv).

## v0.7.4 - 2026-12-04

Touched plugins bumped to **0.7.4** in lockstep (`reports` to **1.0.3**).
`linagora-lemonldap-ng-store` and `open-bastion-plugins` follow the tag.
Compatibility release for LemonLDAP::NG 2.24.

- **packaging**: the store and the Autoloader come with LemonLDAP::NG 2.25,
  not 2.24: the `linagora-lemonldap-ng-store` backport and the Autoloader
  setup now cover every LLNG < 2.25.0, and the READMEs say so.
- **json-file**: `JsonFile` works as an entry of `Choice` and `Combination`
  (#263).
- **oidc-par**: the PAR client uses the OP issuer as the audience of its
  client assertion, which LemonLDAP::NG 2.24 requires. Known limitation: on
  2.24, the PAR endpoint refuses an assertion whose audience is its own URL;
  fixing that needs a change in LemonLDAP::NG core.
- **open-bastion**: import plugins-v0.7.0 and the LemonLDAP::NG 2.23/2.24
  fixes merged since (open-bastion#489, open-bastion#491).
- **tests**: `oidc-federation`, `oidc-jarm`, `oidc-par` and `oidc-rar` pass
  with LemonLDAP::NG 2.24.

## v0.7.3 - 2026-11-23

Touched plugins bumped to **0.7.3** in lockstep: `oidc-id-jag`, `oidc-jar`,
`oidc-resource-indicators`, `pacc`; `reports` keeps its own version line and
goes to **1.0.2**. `linagora-lemonldap-ng-store` and `open-bastion-plugins`
follow the tag. Security fixes from the 2026-11-21 review: several components
now refuse what they used to accept, **check [UPGRADING.md](UPGRADING.md#v073)
before deploying**.

- **linagora-lemonldap-ng-store**: GPG verification now protects installs
  (#262). `gpgVerify` defaults to `required`, and in every mode except
  `disabled` a bad signature or a signature by another key is refused
  (`optional` only tolerates an unsigned archive). Each store gets its own
  keyring, and the signer's full fingerprint, read from gpg's status output,
  must equal the one recorded at `add-store`. Store URLs are compared without
  trailing slashes, so a store added as `https://…/` (as documented) keeps its
  pin; existing state files are migrated. An installed plugin stays bound to
  its store, a name published by two stores needs `--store`, `check --store`
  only checks the plugins of that store, and `verify` exits non-zero on
  failure. The package now depends on `gpg` and `gpgv`.
- **oidc-id-jag**: the `typ` and RAR session-key constants are defined once
  (#256, #257).
- **oidc-jar**: the `getRequestJWT` override is installed once, keeps
  third-party wrappers on re-init, and limits `no strict 'refs'` to one
  statement (#255, #258).
- **oidc-resource-indicators**: a resource server must list the clients
  allowed to target it (`oidcRPMetaDataOptionsRIAuthorizedRP`, empty = none)
  and its access rule must accept the user; any other `resource` is dropped
  from the token audience, on `/authorize`, `client_credentials` and refresh,
  and the scopes of that resource server are removed from the token.
  `resource` on `client_credentials` now reaches the token (it was never
  read) (#260).
- **open-bastion-plugins-autoconfig**: server enrollment on the `pam-access`
  RP is closed by default instead of open to every user, and set to the new
  `--server-admin-rule`; a re-run closes an RP left open by earlier versions.
  New deployments get `pamAccessAllowedRps`. `--require-fingerprint` sets
  `pamAccessRequireFingerprint`. Every run prints the checklist of portal and
  backend settings still to make (#261).
- **pacc**: in strict mode, native clients cannot register `request_uris`,
  `jwks_uri`, `backchannel_logout_uri`, `frontchannel_logout_uri` or a
  malformed `logo_uri` (LLNG #3827, #3838); `paccStrictNativeClientOnly` now
  defaults to on when the key is absent from the configuration (#254).
- **reports**: `/reports/apps`, `/reports/browsers` and `/reports/lastcnx`
  are only served to users matching the new `reportsRule` option, and refused
  with 403 when it is unset; any authenticated user could read them before.
  The session database connection is closed after each report, and a
  database error is reported instead of crashing `lastcnx` (#259).

## v0.7.2 - 2026-11-14

Touched plugins bumped to **0.7.2** in lockstep: `mail-autodiscover`,
`oidc-ciba`, `oidc-global-scopes`, `oidc-grant-management`, `oidc-id-jag`,
`oidc-jar`, `oidc-jarm`, `oidc-par`, `oidc-rar`, `oidc-resource-indicators`,
`oidc-scope-applications`, `pacc`, `twake`. Security fixes from the
2026-11-09/10 review; several plugins now refuse what they used to accept,
**check [UPGRADING.md](UPGRADING.md#v072) before deploying**.

- **mail-autodiscover**: strict `local@domain` email, XML-escaped, with
  `nosniff` and a restrictive CSP (#239).
- **oidc-ciba**: RP rule and scope rules on every path; public clients
  refused (#220, #221).
- **oidc-global-scopes**, **oidc-scope-applications**: scope resolved by the
  flow (PAR, JAR, ID-JAG), per-RP refusals kept (#227).
- **oidc-grant-management**: code flow only; the grant endpoint requires real
  client authentication (#235, #236).
- **oidc-id-jag**: ID Token subjects bounded by the consented scope;
  client-credentials tokens refused (#222, #225).
- **oidc-jar**: `request_uri` fetch follows no redirect and reads only an
  uncompressed 2xx answer (#232).
- **oidc-jarm**: JWT response modes rewritten before core validation (#244).
- **oidc-par**: front-channel values ignored once a request is pushed; PAR
  session kept until the authorization response (#230).
- **oidc-rar**: front-channel details ignored on PAR, rules enforced on
  implicit, consent screen forced when details are present (#226, #228,
  #229).
- **oidc-resource-indicators**: refresh cannot widen the audience (#234).
- **pacc**: any port accepted on a declared loopback redirect URI (RFC 8252
  §7.3), option `paccLoopbackAnyPort` (#253).
- **twake**: account deletion limited to the caller, admin tokens compared by
  digest, `HIDDEN__` names reserved (#219, #223, #224).

## v0.7.1 - 2026-11-05

Touched plugins bumped to **0.7.1** in lockstep: `custom-functions`,
`fixed-logout-redirection`, `json-file`, `ldap-rest`, `matrix-token-exchange`,
`oidc-ciba`, `oidc-federation`, `oidc-id-jag`, `oidc-jar`, `oidc-jarm`,
`oidc-par`, `oidc-rar`, `oidc-scope-applications`, `pacc`, `twake`,
`vault-conf-backend`; `reports` keeps its own version line and goes to
**1.0.1**. Theme: validate untrusted input — JWTs, JSON bodies, user hints,
files — before using it, and stop trusting hosts chosen by a caller. **Check
[UPGRADING.md](UPGRADING.md#v071) before deploying**: several plugins refuse
what they used to accept.

### matrix-token-exchange

- **Security fix — SSRF through listed servers** (#149): every Matrix server,
  listed or accepted through `*`, now goes through `LWPx::ParanoidAgent`.
  Internal targets must be named in the new
  `oidcRPMetaDataOptionsTokenXMatrixInternalHosts`; HTTP proxies are no longer
  used. See [Upgrading from 0.7.x](plugins/matrix/README.md#upgrading-from-07x).
- **Fix — SRV records are tried in RFC 2782 priority order** (#121).

### oidc-federation

- **Security fix — trust chain, fetch and registration hardening** (#124,
  #153, #154, #197–#200, #204, #205): malformed statements, policies and RP
  metadata are refused, chains are verified against configured anchor keys
  and `exp`, fetches are bounded, address-filtered and cached, and federated
  clients register through `oidcRegisterClient` from the chain metadata only,
  never over a configured RP. Details and new options in the
  [README](plugins/oidc-federation/README.md#trust-chain-resolution).

### oidc-ciba

- **Security fix — user hints are verified** (#122, #123, #183–#185):
  `login_hint` and the `id_token_hint` `sub` are resolved through the local
  user backends, `login_hint_token` is refused, and the session keeps the
  backend attributes. `oidcServiceCibaChoice` supports `Auth = Choice`. See
  the [README](plugins/oidc-ciba/README.md#validation).
- **Fix — request validation** (#150–#152): callback and hint payloads must
  be JSON objects, `openid` is matched as a whole scope, and `auth_time` must
  be a sane integer.

### oidc-jar, oidc-par

- **Fix — PAR works whatever the plugin order** (#127): `oidc-par` autoload
  rules use priority `40` and PAR calls JAR back on the resolved request. See
  [oidc-par README](plugins/oidc-par/README.md#interaction-with-oidc-jar).
- **Fix — request object validation** (#128, #157–#159): non-object payloads
  are refused, dates must be finite numbers and `jti` a non-empty string with
  a replay-safe digest. See the [JAR README](plugins/oidc-jar/README.md#validation).

### oidc-id-jag

- **Fix — JWT and claim validation** (#125, #126, #155, #156): non-object JWT
  parts are refused, dates must be finite and `jti` a non-empty string. See
  [What is checked](plugins/oidc-id-jag/README.md#what-is-checked).

### oidc-jarm

- **Security fix — state is consumed only after verification** (#129, #130):
  JWE is decrypted and the JARM response verified before the one-time state
  is burned; non-object payloads are refused.

### oidc-rar

- **Fix — non-ASCII `authorization_details`** (#131): raw UTF-8, `\u` escapes
  and PAR round-trips all yield the intended characters, invalid UTF-8 is
  refused, and responses are UTF-8 on LLNG <= 2.23.2. See
  [Character encoding](plugins/oidc-rar/README.md#character-encoding).

### oidc-scope-applications

- **Fix — display rules use the token user** (#133): the `applications` claim
  is built from the access token session, so a foreign SSO cookie cannot leak
  that user's menu.
- **Fix — whole-token scope matching** (#132): `my-applications` is no longer
  the `applications` scope. The plugin now requires LLNG >= 2.23.2.

### pacc

- **Fix — native client registration** (#134, #188): the hook returns what
  the core expects, loopback URIs are matched strictly, and
  `paccAllowNativeClientRegistration = 0` now really refuses them. Dynamic
  registration must be enabled; public clients need
  `oidcServiceAllowDynamicRegistration = 2`. See the [README](plugins/pacc/README.md).
- **Removed — the dead registration hook** (#206).

### json-file

- **Fix — file validation** (#145, #146, #186): a malformed document, user
  entry or group now disables the backend instead of dying, and runtime
  attributes (`_*`, `groups`, `ipAddr`, `UA`, `authenticationLevel`) can no
  longer be overridden from the file. See the
  [README](plugins/json-file/README.md#json-file-format).

### ldap-rest

- **Fix — non-ASCII passwords and names** (#120, #147, #148, #187): values
  are encoded once as UTF-8, invalid UTF-8 is refused, and `.`/`..` logins
  cannot escape the entry path.

### vault-conf-backend

- **Fix — malformed OpenBAO responses** (#142, #166–#170): tokens, KV
  payloads, key lists, `cfgNum` and lock records are validated; an unreadable
  lock is no longer stolen. See the
  [README](plugins/vault-conf-backend/README.md#lock-stuck-after-manager-crash).

### twake

- **Fix — application accounts page** (#139–#141): the redirect header no
  longer carries a newline, JSON bodies must be objects, the missing template
  and JavaScript are restored, and the page works with stock Bootstrap with
  en/fr/es/it translations.

### custom-functions

- **Fix — input validation** (#119, #143): `isPrivateIp` only accepts one
  strict address, and `uuid()` hashes unflagged Latin-1 strings as UTF-8.
  UUIDs computed from such input change; ASCII and decoded characters do not.
  See the [README](plugins/custom-functions/README.md#uuidvalue-namespace).

### reports

- **Fix — CSV hardening** (#137, #161): every field is quoted, double quotes
  are doubled, formula prefixes are neutralised, and the body is UTF-8 with a
  matching `Content-Length`. See the [README](plugins/reports/README.md#csv-format).

### fixed-logout-redirection

- **Fix — invalid target URL** (#144): `init` accepts only an `http`/`https`
  URL with a host and refuses anything else instead of dying.

## v0.7.0 - 2026-11-04

Touched plugin bumped to **0.7.0**: `matrix-token-exchange`.
Theme: the Matrix token exchange no longer trusts any server for any user, and
can tell users of several Matrix servers apart.

### matrix-token-exchange

- **Security fix — any Matrix server could get tokens for any portal user**
  ([#110](https://github.com/linagora/lemonldap-ng-plugins/issues/110)): an
  exchange without `audience`, or targeting the calling client, skipped the
  `oidcRPMetaDataOptionsTokenXAuthorizedMatrix` allowlist, and the server's
  answer was trusted for users of another domain. The allowlist is now
  checked on every exchange, an empty list accepts no server, the server must
  answer for one of its own users, and a localpart can no longer swallow `@`.
  See [UPGRADING.md](UPGRADING.md).
- **Security fix — public Relying Parties are no longer valid targets**:
  Matrix OpenID tokens are handed to widgets and integration managers, so
  anyone holding one could get a token for a public RP without a secret. The
  client must now authenticate, and a public RP is refused.
- **Fix — cross-RP exchange needs the target's consent**: an exchange towards
  another Relying Party now requires the caller in the target's
  `oidcRPMetaDataOptionsTokenXAuthorizedRP`, as in LLNG token exchange.
- **Feature — `oidcRPMetaDataOptionsTokenXMatrixUser=mail`** looks
  `@user:domain.tld` up as `user@domain.tld`, so users of several Matrix
  servers sharing one user database stay apart. With this mapping the
  authorized list may be `*`; see [UPGRADING.md](UPGRADING.md).
- **Fix — Matrix server names are parsed strictly** (#113, #114):
  `serverResolve()` accepts bracketed IPv6 literals (`[2001:db8::1]`), rejects
  bare IPv6 names, and checks ports in `1..65535` in names, `.well-known`
  delegation and SRV records.
- **Hardening — servers accepted through `*` are contacted with
  `LWPx::ParanoidAgent`**, which refuses loopback, private, link-local and
  shared addresses after DNS resolution.

### Tooling & CI

- **JUnit test evidence** is now published for every plugin/ref run and
  attached to automatic releases (#107, #108, #109).

## v0.6.1 - 2026-11-02

Touched plugins: `ssh-ca` bumped to **0.6.1**; the other three open-bastion
plugins stay at 0.6.0. Sources pinned to the open-bastion tag
`plugins-v0.6.1` (4892d6d).

### ssh-ca

- **Security fix — the decoder accepted an ECDSA key whose curve disagreed
  with its type** (#401): a blob naming `nistp521` under `ecdsa-sha2-nistp384`
  was accepted and graded as a P-384 key, so its size described material it
  does not hold. The curve and the public point are now checked, as `sshd`
  does.

### oidc-acr-claims

- **Compatibility with LLNG 3.0**: core now emits `acr` and `auth_time` on
  every JWT access token, without a per-RP toggle. The plugin remains
  harmless there (and still fills the claims for opted-in RPs), but is only
  needed on 2.23.x. Tests now accept the core behaviour.
- **Update translations**

## v0.6.0 - 2026-10-20

Touched plugins bumped to **0.6.0** in lockstep: `ldap-rest` (new),
`krb-provisioning`, `oidc-device-authorization`, `oidc-device-organization`,
`oidc-jarm`, `pam-access`, `ssh-ca`, plus 17 plugins whose only change is the
new translations.
Theme: the security audit of the open-bastion SSO chain — ssh-ca, pam-access
and the device grant. **This round changes behaviour operators may rely on:
read [UPGRADING.md](UPGRADING.md) before deploying.** In particular,
`pam-access` now requires **open-bastion 0.7.0 or later** (upgrade note 6).

### ssh-ca

- **Security fix — the administration endpoints performed no authorization**
  ([#58](https://github.com/linagora/lemonldap-ng-plugins/issues/58)): any SSO
  user could list and revoke every certificate. New `sshCaAdminRule`,
  **denying while unset**.
- **Security fix — cross-site POSTs** (#62): `/ssh/sign`, `/ssh/myrevoke` and
  `/ssh/revoke` now require `application/json` and refuse a foreign `Origin`.
- **Security fix — the CA private key no longer lingers in `/tmp`** (#60).
- **Fix — KRL robustness** (#59, #64, #65): atomic writes under a shared lock
  (a truncated KRL locked every host out of SSH), framing checked before
  `/ssh/revoked` serves it, serial validated by the broker revocation handler.
- **Fix — no rate limit on `/ssh/sign`** (#63): `sshCaSignMaxPerHour` and
  `sshCaMaxCertsPerUser` (20 each, `0` disables).
- **Fix — concurrent writes lost certificates** (#66): one session key per
  certificate; older sessions are migrated on their next write.
- **Feature — key type and size policy** (#61): `sshCaAllowedKeyTypes`,
  `sshCaMinKeyBits`.
- **Input validation** (#67); the unused `sshCaKeyType`,
  `sshCaCertDefaultValidity` and `sshCaSerialPath` are gone.

### pam-access

- **Feature — signed answers** (#100, open-bastion#339): with
  `Accept: application/ob-pam-response+jwt`, the `/pam/*` endpoints answer a
  JWS bound to the request (`X-Nonce` required) and signed with the key
  published at `/oauth2/jwks?client_id=`. Nothing changes without the header.
- **Feature — `X-Signature-256` request verification** (#81, open-bastion#188):
  `pamAccessRequestSigningMode` (`off` / `optional` / `required`), off by
  default. Read upgrade note 10 before choosing `required`.
- **Security fix — `/pam/verify` and `/pam/userinfo` did not check the
  caller's scope** (#51); the scope is now matched exactly on every endpoint.
- **Security fix — any device-grant token was accepted and any host could
  declare itself a bastion** (#50): new `pamAccessAllowedRps`, empty by
  default.
- **New — `POST /pam/whoami`**: an enrolled server reads back the device id
  it was assigned (the `bastion=<id>` of hop certificates).
- **Removed — the deprecated `/pam/bastion-token`** (#57), with
  `pamAccessBastionJwtTtl` and `pamAccessBastionMaxSeenAge`.
- **Fix — bastion vouchers** (#54, #55, #56): one session record per voucher,
  so concurrent logins no longer lose one; unbound vouchers capped by
  `pamAccessBastionVoucherUnboundTtl` (or refused with
  `pamAccessRequireFingerprint`); an unusable source address now refuses
  instead of minting an unpinned certificate.
- **Fix — a one-time token could be accepted twice** (#53).
- **Fix — `pamAccessHeartbeatRequired` and `pamAccessInactiveThreshold` were
  ignored** (#52).

### oidc-device-authorization

- **Fix — a poll could overwrite an admin approval or denial** (#69), and
  **a device_code could be exchanged twice** (#68).
- **Security fix — the user code is no longer stored nor logged in clear**
  (#73, #83, #84): keyed (HMAC) lookup index, digest in logs and audit records.
- **Feature — user code bounds and lockout** (#70):
  `oidcServiceDeviceAuthorizationMaxFailures`, `...LockoutDelay`.
- Error page sanitised, README corrected (#74, #75).

### oidc-device-organization

- **Fix — the enrollment failed open when the device session could not be
  created** (#72); it now answers `server_error`.
- **Fix — the device session outlived its refresh token** (#75).
- **Tests** for the identity-critical paths (#71).

### ldap-rest (new)

- **Feature — password change and registration through
  [ldap-rest](https://github.com/linagora/ldap-rest)**
  (`Password::LdapRest`, `Register::LdapRest`), for portals not allowed to
  write into the directory.

### krb-provisioning

- **Feature — a password changed on the portal reaches Kerberos at once**,
  instead of at the next password login.

### oidc-jarm

- **Fix — the manager rejected RPs without JARM encryption**: the key
  management algorithm select now offers `None`.

### Translations

- **Spanish and Italian**: manager strings of every plugin above and of 17
  others, portal strings of `oidc-device-authorization`, `pam-access` and
  `ssh-ca`.

### Packaging and tooling

- A plugin's `debian/NEWS` is shipped as `NEWS.Debian`, shown by
  apt-listchanges on upgrade.
- `open-bastion-plugins-autoconfig` writes the denying `sshCaAdminRule`
  explicitly and logs the rule to set.
- The LLNG test clone is retried on transport failures, which no longer fall
  back silently to the default branch.

## v0.5.5 - 2026-10-15

Update new manager

## v0.5.4 - 2026-10-12

Touched plugins bumped to **0.5.4** in lockstep: `lang-mn` (new),
`new-manager`.

### new-manager

- **Third-party license notices are shipped with the bundles**
  (`static/new/*.licenses.txt`), and the unused `web-vitals` module
  (Apache-2.0) is no longer bundled.

### lang-mn (new)

- **Feature — Mongolian portal**: `mn.json` and the `mn.png` flag, installed
  next to the core languages in the portal static directory (not merged into
  an existing file). Enabled by adding `mn` to `languages` in the `[portal]`
  section of `lemonldap-ng.ini`.

### Packaging

- **Fix — portal-only plugins no longer pull the store**: a package shipping
  only portal files (static, templates, translations) has no `Pre-Depends`
  on `linagora-lemonldap-ng-store` and installs on any LLNG version.

## v0.5.3 - 2026-10-09

Touched plugins bumped to **0.5.3** in lockstep: `new-manager` (new).

### new-manager (new)

- **Feature — the new LemonLDAP::NG 3.0 manager interface on 2.23**:
  configuration, sessions, notifications and second factors explorers, and a
  home page summarizing the enabled modules. Append `newManager` to
  `enabledModules`: the historical interface stays the default and gets a
  "New manager (beta)" tab, the new one a link back. The bundles are the
  readable build of the LLNG new manager, patched for the 2.23 APIs.
- The Debian package conflicts with `liblemonldap-ng-manager-perl (>= 3.0.0~)`,
  which ships this interface.

### store

- **Feature — plugins can ship manager templates** (`manager-templates/`).
- **Feature — `nstruct.json` for the new manager on LLNG < 3.0**:
  `llng-build-manager-files` builds it (with the plugin overrides) when the
  installed `Build.pm` can not.
- **Fix — upgrading the store together with a plugin did not rebuild the
  manager files**: dpkg runs no trigger for a package configured in the same
  run, the store now also rebuilds on configure.

### Packaging

- Plugin Debian packages now install `manager-static/` and
  `manager-templates/`, and `plugin.json` accepts extra Debian relations
  (`"debian": {"depends": [...], "conflicts": [...]}`).
- `linagora-llng-build-manager-files` is kept until LemonLDAP::NG 3.0 (it
  generates the new manager metadata).

## v0.5.2 - 2026-08-31

Touched plugins bumped to **0.5.2** in lockstep: `pam-access`.
Theme: server-to-server endpoints must not look like authentications.
Operators running the CrowdSec agent should upgrade.

### pam-access

- **Fix — a bastion could be made to ban itself from its own SSO, and more
  generally trigger any alerting plugin.**

## v0.5.1 - 2026-08-29

### oidc-global-scopes

- **Feature — global scopes are now published in OIDC discovery**.

### store

- **`llng-build-manager-files` re-synced with upstream**

### Compatibility

- **Minimum supported LemonLDAP::NG is now 2.23.2**

### Tooling & docs

- **Fix — `.llng-test` no longer breaks on a system perl upgrade**

## v0.5.0 - 2026-08-26

Touched plugins bumped to **0.5.0** in lockstep: `oidc-id-jag` (new).

### oidc-id-jag (new)

- **Feature — Cross-App Access (XAA)**, both ends of
  [draft-ietf-oauth-identity-assertion-authz-grant](https://datatracker.ietf.org/doc/draft-ietf-oauth-identity-assertion-authz-grant/),
  as two separately autoloaded modules. Issuing side: a confidential client
  exchanges one of its tokens against a short-lived `oauth-id-jag+jwt`
  assertion targeting another authorization server. Consuming side: a client
  redeems such an assertion with the RFC 7523 JWT Bearer grant and gets a
  local access token, after signature, audience, freshness, client and
  single-use `jti` checks.
- RFC 9396 `authorization_details` travel with the assertion, narrowed by the
  target relying party's type allowlist. An ID token used as `subject_token`
  no longer requires the client to be allowed refresh tokens.
- Discovery advertises the token exchange and jwt-bearer grants and
  `identity_chaining_requested_token_types_supported`; the new
  `oidcGenerateIdJag` hook lets other plugins enrich the assertion.
- The draft is not stabilized: claim names and behaviour may still change.

## v0.4.1 - 2026-08-21

Touched plugins bumped to **0.4.1** in lockstep: `oidc-acr-claims`,
`oidc-ciba`, `oidc-device-authorization`, `oidc-device-organization`.
Theme: catching up with the LemonLDAP::NG `master` branch. Everything
here is a no-op on the released 2.23 branch.

### oidc-acr-claims, oidc-ciba, oidc-device-authorization, oidc-device-organization

- **Fix — `getApacheSession()` now requires an explicit session kind**.
  Upstream dropped the implicit `SSO` default, so calls without `kind`
  return undef: `acr` / `auth_time` vanished from JWT access tokens, the
  CIBA grant lost its user session, and device flows answered
  `access_denied` (which also broke the `pam-access` suite). All five
  call sites now pass `kind => 'SSO'`, like core does.

### store

- **Fix — `test` / `keyTest` of manager overrides compiled into `qr//`**.
  `llng-build-manager-files` copied them verbatim into the generated
  `Manager/Attributes.pm`, where a plain string makes every
  configuration save die with `Malformed test for <attribute>/<key>`.
  Affected `oidc-global-scopes`, whose two attributes were unusable as
  soon as a value was set. Deployed installations must re-run
  `llng-build-manager-files` to regenerate `Attributes.pm`.

## v0.4.0 - 2026-07-28

Touched plugins bumped to **0.4.0** in lockstep: `custom-functions` (new),
`pam-access`, `twake`, `json-file`, `matrix-token-exchange`,
`oidc-global-scopes`, `oidc-par`. Theme: a new library of custom functions,
and catching up with the LemonLDAP::NG `master` branch that replaced `v2.0`
upstream.

### custom-functions (new)

- **Feature — extra functions for `customFunctions`**, usable in rules,
  macros and headers. For now:
  - `uuid($value, $namespace)` returns the name-based UUID version 5
  - `isPrivateIp($ip, @networks)` returns 1 when the IP address is in the
    RFC 1918 private space

### pam-access, twake, json-file

- **Fix — LLNG `master` compatibility: `groupsAndMacros()` is gone**.
  Upstream removed `Lemonldap::NG::Portal::Main::Run::groupsAndMacros()`
  along with the `groupsBeforeMacros` option it implemented (#3482, "groups
  are now always computed before macros"). They now go through a local shim
  that still delegates to the portal when it provides the method, so the
  option keeps being honoured on LLNG <= 2.23. Same fix applied to the
  `json-file` example script.

### matrix-token-exchange, oidc-global-scopes, oidc-par

- **Fix — test suites adapted to upstream text strings**. LLNG moved its
  internals to text strings (#2748) and `t/test-lib.pm` gained `use utf8`

## v0.3.11 - 2026-06-30

Touched plugins bumped to **0.3.11** in lockstep: `mail-autodiscover`. Theme:
make the advertised IMAP/SMTP servers configurable instead of shipping bad
hardcoded defaults.

### mail-autodiscover

- **Fix — make the IMAP/SMTP servers configurable**. The server names were
  hardcoded at compile time (`imap.mydomain.tld` / `smtp.mydomain.tld`) and
  interpolated once into the autodiscover XML template, so they could not be
  changed without editing the module and shipped with unusable defaults. The
  template now uses placeholders that are substituted per request from the LLNG
  configuration.
- **New custom parameters** (with sane fallbacks): `mailAutodiscoverImapServer`
  (default `imap.example.com`), `mailAutodiscoverSmtpServer` (default
  `smtp.example.com`), `mailAutodiscoverImapPort` (default `993`) and
  `mailAutodiscoverSmtpPort` (default `465`).
- **Environment variable overrides** (handy for Docker/Helm):
  `LLNG_MAILAUTODISCOVER_IMAP_SERVER`, `LLNG_MAILAUTODISCOVER_SMTP_SERVER`,
  `LLNG_MAILAUTODISCOVER_IMAP_PORT` and `LLNG_MAILAUTODISCOVER_SMTP_PORT`. Each
  value is resolved as environment variable → LLNG custom parameter → built-in
  default, the environment variable taking precedence.

## v0.3.10 - 2026-06-25

Touched plugins bumped to **0.3.10** in lockstep: `pam-access`. Theme: keep a
bastion hop certificate's fingerprint bindable for the whole backend SSH
session, not just for the certificate's own (short) validity.

### pam-access

- **Fix — bind the hop-cert fingerprint to a session window, not the cert
  TTL**. The ephemeral certificate issued by `/pam/bastion-cert` is
  deliberately short-lived (~120s, `pamAccessBastionCertTtl`) — just long
  enough for `sshd` to accept it at connection time. But the resulting backend
  SSH session lives much longer, and a later `sudo` (with a fresh one-time
  token) on that still-open session legitimately presents the same fingerprint.
  Gating `_checkSshFingerprint` on the cert's `expires_at` broke `sudo` a couple
  of minutes into every session. A separate binding window is now stored on the
  ephemeral record (`binding_expires_at`); `_checkSshFingerprint` and the prune
  loop accept/keep the fingerprint until that window elapses, falling back to
  `expires_at` for records minted before the field existed, while still
  returning the real `expires_at` so voucher minting keeps cert semantics.
- **New option `pamAccessBastionBindingTtl`** (default `86400`, i.e. 24h):
  how long a hop certificate's fingerprint stays bindable on the target
  backend, independent of `pamAccessBastionCertTtl`. Must be a positive
  integer; values below the cert TTL are raised to it. Only affects hop
  certificates (`/pam/bastion-cert`); direct `_sshCerts` certificates keep
  their own (longer) validity.

### Tooling & docs

- **`rpm/`** — add RPM build scripts (`build-rpms.sh`, `build-repo.sh`)
  to package the plugins and assemble a YUM/DNF repository.

## v0.3.9 - 2026-06-22

Touched plugins bumped to **0.3.9** in lockstep: `pam-access`. Theme: let
device-id enrollments resolve their authoritative server group when
`pamAccessServerGroups` is configured.

### pam-access

- **Fix — resolve the server group by OIDC `client_id`, not by `_deviceId`**.
  `pamAccessServerGroups` is keyed by `client_id` (one OIDC client per project,
  the group shared by every bastion of that project), while `_deviceId` is the
  per-device SHA-256 digest used as the audit / voucher-binding identity. Both
  `/pam/authorize` and `/pam/bastion-token` were passing `_deviceId` to the
  group resolver; since that digest is never a key of `pamAccessServerGroups`,
  every enrollment carrying a `_deviceId` was rejected with
  `Unknown enrolled server` even though its `client_id` was correctly mapped.
  The group is now resolved by `client_id`, with `_deviceId` kept as the
  audit / voucher-binding identity. Enforcement is unchanged — a caller-forged
  group that contradicts the mapping is still rejected. Adds
  `10-PamAccess-ServerGroupsDeviceId.t`, covering the previously-untested
  combination of `oidc-device-organization` (which stamps `_deviceId`) with a
  configured `pamAccessServerGroups`.

## v0.3.8 - 2026-06-17

Touched plugins bumped to **0.3.8** in lockstep: `oidc-device-organization`,
`oidc-device-authorization`, `pam-access`. Theme: give every enrolled host a
stable per-device identity when a whole project shares one OIDC `client_id`,
carry that identity end-to-end as the bastion/server id, and fix the
device-grant flow under `hashedSessionStore`.

### oidc-device-organization

- **Feature — stamp a per-device id (`_deviceId`) on the token session**. With
  one OIDC `client_id` per _project_, `client_id` no longer identifies an
  individual bastion, so the voucher binding and a backend's allowed-bastions
  allowlist had nothing unique to pin on. The synthetic per-device session id
  created at enrollment is now exposed as `_deviceId` for the rest of the
  chain to consume.
- **Security — derive `_deviceId` as a domain-separated digest, not the raw
  session id**. `_deviceId` is surfaced in tokens and API responses (e.g. the
  `/pam/bastion-token` probe), so stamping the raw synthetic session id leaked
  a live credential that could be replayed as a `lemonldap` cookie to
  impersonate the synthetic session. It is now `sha256_hex` of the session id
  with a domain-separating prefix — deterministic, unique per device, one-way,
  and guaranteed never to collide with a LLNG backend storage key (itself a
  `sha256_hex` under `hashedSessionStore`). `user_session_id` keeps pointing to
  the real session id for lookups.

### oidc-device-authorization

- **Feature — forward `_deviceId` into the access-token session**.
  `_generateTokens` carries `_deviceId` through to the access token so the
  per-device id reaches the PAM endpoints.
- **Fix — make device sessions work under `hashedSessionStore`**. The
  `user_code`/`device_code` device-authorization sessions are stored under a
  fixed id (the SHA-256 of the code) with `hashStore => 0`, but the lookups
  omitted `hashStore => 0`. With `hashedSessionStore` enabled,
  `getApacheSession` then searched under `sha256_hex(id)` and never found
  them: the verification page could not resolve the `user_code`, approval
  silently failed, and the token exchange returned `expired_token` — breaking
  every device-grant enrollment (including org-device bastion enrollment). All
  fixed-id session lookups/updates/removals now force `hashStore => 0` to match
  how the sessions are created; the real user SSO-session lookup is left to
  respect `hashedSessionStore`.

### pam-access

- **Feature — use the per-device id as `bastion_id`/`server_id` under a shared
  `client_id`**. `/pam/authorize`, `/pam/bastion-token` and `/pam/bastion-cert`
  now prefer `_deviceId` as the server/bastion id, falling back to `client_id`
  for legacy enrollments. `/pam/heartbeat` re-carries `_deviceId` into the
  refreshed access token so the id survives refreshes instead of reverting to
  the shared `client_id` after the first heartbeat.
- **Fix — reuse the bastion voucher across concurrent sessions**. A user who
  holds several SSH logins on the same bastion at once shares a single
  `(bastion_id, user)` voucher across them. Minting a fresh nonce on every
  `/pam/authorize` overwrote the nonce already exported into the other live
  sessions' shells, which then failed at `/pam/bastion-cert` with
  `voucher_mismatch` (symptom: "works only from the most recent login").
  `_mintBastionVoucher` now reuses a still-valid nonce and only extends its
  expiry (never shortens a live voucher), generating a new nonce only when none
  is usable. Voucher minting is gated on the PAM login service
  (`pamAccessBastionVoucherServices`, default `sshd ssh`) so a `sudo`
  authorization check on the bastion has no voucher side effect.

## v0.3.7 - 2026-06-16

Touched plugins bumped to **0.3.7** in lockstep: `pam-access`. Theme: make
the bastion-hop endpoints work under the realistic "one OIDC `client_id` per
project" model, where the device-grant session carries no per-host server
group.

### pam-access

- **Fix — stop gating the bastion endpoints on the caller's `server_group`**.
  `/pam/bastion-token` and `/pam/bastion-cert` previously re-derived the
  caller's group from the access-token session and rejected it unless it was
  in `pamAccessBastionGroups`. With a single OIDC `client_id` shared by every
  host of a project, the device-grant session carries no per-host
  `server_group`, so this always resolved to `default` and rejected every
  legitimate bastion hop. The group check is removed at both endpoints. The
  security property — a bastion may mint credentials only for a user who
  actually connected to it — is carried entirely by the `(bastion_id, user)`
  voucher, which `/pam/authorize` mints only for a host whose resolved
  `server_group` is in `pamAccessBastionGroups`. `/pam/bastion-cert` verifies
  that voucher, so its existence already proves the caller was a legitimate
  bastion at connection time.
- **Change — resolve `/pam/bastion-token`'s informational group
  authoritatively**. The `bastion_group` carried in audit logs, the probe
  response and the signed JWT is now resolved through `pamAccessServerGroups`
  rather than trusted from the request body: when the `client_id`→group
  mapping is configured the mapped group is authoritative (a forged or
  mismatched body group is rejected, as in `/pam/authorize`), so a
  caller-forgeable group is never signed into the JWT. Legacy mode (empty
  mapping) keeps trusting the caller-claimed value. The group remains
  informational for this endpoint — no bastion-group gate is reintroduced.

## v0.3.6 - 2026-06-16

Touched plugins bumped to **0.3.6** in lockstep: `pam-access`. Theme: make
the `/pam/bastion-cert` vouching hop work end-to-end with the `/pam/authorize`
SSH-fingerprint binding, and let deployments behind NAT/PAT or a reverse proxy
opt out of source-address pinning.

### pam-access

- **Fix — accept ephemeral bastion-hop certificates on `/pam/authorize`**.
  Once the backend forwards the ephemeral certificate's public-key
  fingerprint, the `/pam/authorize` SSH-fingerprint binding
  (`_checkSshFingerprint`) rejected the vouched hop as "fingerprint not-found"
  because that fingerprint was never recorded anywhere. `/pam/bastion-cert`
  now registers the issued fingerprint at signing time under a dedicated
  per-fingerprint persistent-session key (`_pamEphCert::<fp>`), consulted
  first by `_checkSshFingerprint`. It is stored outside `_sshCerts` on
  purpose: concurrent hops (`scp host1: host2:`) cannot clobber each other
  (per-key `Session->update` merge) and ssh-ca's SSO cert records are left
  untouched. Entries self-expire with the certificate TTL.
- **Feature — `pamAccessBastionCertPinSourceAddress`**. New boolean option
  (default `0`) gating whether `/pam/bastion-cert` pins the issued certificate
  to the bastion's IP via the `source-address` critical option. Enable it
  whenever there is no NAT/PAT between the bastions and the portal — a free,
  transparent hardening so a leaked certificate is only usable from the
  bastion that requested it. Left off by default so deployments where the
  address LLNG observes differs from the bastion's SSH egress address (reverse
  proxy, multi-homed bastion, NAT/PAT) are not broken. The pin was previously
  unconditional.

## v0.3.5 - 2026-06-15

Touched plugins bumped to **0.3.5** in lockstep: `pam-access`,
`oidc-device-authorization`. Theme: fleet visibility from the Open Bastion
heartbeat (who is connected and what each enrolled machine runs), plus an
authorization fix so device-grant tokens honour the same per-user scope
gate as the authorization-code flow.

### pam-access

- **Feature — connected users from heartbeat**. `/pam/heartbeat` now
  persists the list of users currently connected on a server, reported by
  `ob-heartbeat` in a `sessions` array, into the refresh-token session as
  `_pamSessions` (JSON) plus a `_pamSessionCount`, on the same model as
  `_pamStats` — letting administrators see "who is connected" per machine.
- **Feature — node role from heartbeat**. The `node_role` reported by
  `ob-heartbeat` (`bastion` | `standalone` | `backend`) is stored as
  `_pamNodeRole` next to the existing `_pamVersion`, so the SSO can show
  what each enrolled machine runs.
- **Hardening** — `_pamSessions` is always persisted as a JSON array; a
  non-array `sessions` payload is now coerced to `[]` (with a warning)
  instead of being stored as an inconsistent JSON type while
  `_pamSessionCount` is 0. Covered in `t/07-PamAccess-Heartbeat.t`.

### oidc-device-authorization

- **Fix — resolve granted scope through `getScope` at approval**. The device
  authorization endpoint is pre-auth, so the scope requested there was
  unfiltered and propagated verbatim into the issued tokens, bypassing the
  core `getScope` gate the authorization-code flow applies — neither
  declared-scope filtering (`oidcServiceAllowOnlyDeclaredScopes`) nor the
  per-user dynamic scope rules (`rpScopeRules`) were enforced for
  device-grant tokens. `submitVerification` now resolves the requested scope
  via `getScope` at approval time, where `$req->userData` is the consenting
  user, and stores the resolved scope on the device authorization.

## v0.3.4 - 2026-06-12

Touched plugins bumped to **0.3.4** in lockstep: `pam-access`, `ssh-ca`,
`oidc-device-authorization`. Theme: certificate-based bastion→backend
vouching for Open Bastion (replacing the structurally-broken JWT
`/pam/bastion-token` hop), plus correctness hardening on the device-grant
token endpoint.

### pam-access

- **Feature — `/pam/bastion-cert` certificate vouching**. A new
  server-to-server endpoint signs a short-lived ephemeral SSH user
  certificate for a bastion→backend hop. The bastion proves (1) a valid
  device-grant token for a bastion group and (2) a fresh `(bastion, user)`
  voucher minted by `/pam/authorize` when the user actually connected to it.
  The certificate is pinned to the vouching bastion's IP (`source-address`
  critical option) and encodes the bastion identity in its key-id so a
  backend can enforce its allowed-bastions list. Supersedes the
  structurally-broken JWT `/pam/bastion-token`, now deprecated.
- **Hardening** — `pamAccessBastionVoucherTtl` / `pamAccessBastionCertTtl`
  are validated as positive integers (warn + fall back to the default on
  misconfiguration) instead of feeding garbage to the expiry math and
  `ssh-keygen -V`. Internal voucher-check failures (session backend error,
  corrupted voucher map) now return HTTP 500 `voucher_check_failed` instead
  of 403, so clients and monitoring don't read them as an authorization
  denial. New POD documents the endpoint, the `/pam/authorize` voucher
  fields, the `/pam/bastion-token` deprecation and the `pamAccessBastion*`
  config keys.

### ssh-ca

- **Feature — `_signSshKey` validity / source-address options**. The signing
  helper accepts an optional `$opts` hashref letting callers (pam-access
  bastion-cert vouching) set a sub-minute `validity` (`-V` spec) and a
  `source-address` critical option that pins the issued certificate to a
  given IP/CIDR, enforced natively by sshd. `$opts` is normalized to `{}`
  unless it is a HASH ref.

### oidc-device-authorization

- **Fix — single-use `device_code`**. The device authorization is now
  consumed before the tokens are minted, so a second poll at the normal
  RFC 8628 cadence can no longer exchange the same approved code twice for a
  duplicate token set.
- **Fix — strip `offline_access` from the granted scope**. Mirroring the
  core token endpoint, `offline_access` gates the offline refresh token but
  is no longer advertised in the access token, the response `scope`, the ID
  token or the refresh token (it is a request marker, not a granted scope).

## v0.3.3 - 2026-06-12

Touched plugins bumped to **0.3.3** in lockstep: `oidc-device-authorization`,
`oidc-device-organization`, `pam-access`. Theme: long-lived **offline**
tokens for organization devices (Open Bastion), so an enrolled server keeps
a durable machine identity decoupled from the admin's SSO session.

### oidc-device-authorization

- **Fix — issue offline refresh tokens independently of the online
  `RefreshToken` option**. `_generateTokens` now mirrors the core token
  endpoint: an _offline_ refresh token is gated by the `offline_access`
  scope **plus** `oidcRPMetaDataOptionsAllowOffline`, while an _online_
  refresh token is gated by `oidcRPMetaDataOptionsRefreshToken`. These are
  two independent gates, so `AllowOffline` alone is now enough to mint an
  offline refresh token even when the online `RefreshToken` option is off
  (previously an offline token required the online option to also be set).
  Offline tokens stay standalone (no `user_session_id`), carrying the user
  info — e.g. the synthetic organization identity injected by
  `oidc-device-organization`.

### oidc-device-organization

- **Feature — keep `offline_access` for organization devices**.
  `handleOrganizationDevice` no longer strips `offline_access` from the
  scope, so an organization device receives a long-lived offline refresh
  token (durable machine identity per RFC 8628 / OIDC `offline_access`)
  instead of an online one tied to the admin's SSO session. The classic
  objection — offline refresh re-resolves the synthetic `client_id` in the
  UserDB and fails — does not apply: Open Bastion never uses the core
  `/oauth2/token` refresh grant for these tokens; `pam-access`
  `/pam/heartbeat` mints access tokens directly from the refresh token's
  stored synthetic session data, so the UserDB is never queried at refresh
  time.

### pam-access

- **Fix — scope-check the refresh token in `/pam/heartbeat` (security)**.
  The endpoint mints access tokens and slides the refresh token's lifetime,
  so it now requires the refresh token to actually carry the `pam` /
  `pam:server` scope (`PAM_*` → HTTP 403 `Invalid token scope`). Without
  this gate, any device-code refresh token issued for another RP/scope could
  call `/pam/heartbeat` to obtain access tokens and keep itself alive
  indefinitely. Same scope gate as `/pam/authorize` and
  `/pam/bastion-token`.
- **Feature — `/pam/heartbeat` mints a fresh access token and renews the
  offline session**. The endpoint now resolves the RP from the refresh
  token's `_clientConfKey` (falling back to a `client_id` lookup), mints a
  fresh access token from the stored synthetic session data via
  `newAccessToken` (returned as `access_token` + `expires_in`), and slides
  the refresh-token session's `_utime` forward by the RP's
  `OfflineSessionExpiration`. A live server that keeps beating thus never
  ages out, while a server that stops beating is purged after that grace
  window. Minting locally (rather than via the core refresh grant) keeps the
  server identity self-contained and avoids the UserDB re-resolution that
  fails for synthetic organization identities.

## v0.3.2 - 2026-06-12

Touched plugin bumped to **0.3.2**: `pam-access`.

### pam-access

- **Fix — probe mode for `/pam/bastion-token`**. When the request body
  carries `"probe": true`, the endpoint returns the `bastion_id`
  (derived from the token's `client_id`) directly, skipping the per-user
  `_pamSeen` recency gate and without minting a usable JWT. The earlier
  checks (valid device-grant token, scope, and group membership in
  `pamAccessBastionGroups`) still apply, so only a legitimate bastion can
  learn its own id. Lets `ob-bastion-id` self-identify — it previously
  got HTTP 403 because its synthetic probe user can never satisfy the
  recency gate.

## v0.3.1 - 2026-06-06

- **store** - Add fix for LLNG 2.23.0

## v0.3.0 - 2026-05-26

Touched plugin bumped to **0.3.0**: `krb-provisioning` (new).

### krb-provisioning (new)

- **Feature — on-the-fly Kerberos provisioning from SSO logins**: at each
  real (password-based) login, (re)sets the user's Kerberos key equal to the
  password just validated by the SSO, by talking to `kadmind` through
  `Authen::Krb5::Admin` (libkadm5). Lets a dedicated MIT KDC issue tickets for
  users whose identities live in a separate general LDAP directory the KDC
  cannot delegate to. Creates the principal on first login (`addprinc`) and
  resets its key on every subsequent login (`cpw`) to absorb password drift.

## v0.2.2 - 2026-05-20

Touched plugin bumped to **0.2.2**: `pam-access`.

### pam-access

- **Fix** — new `pamAccessChoice` option. When LemonLDAP::NG is
  configured with Choice authentication (`Auth = Choice`,
  `UserDB = Choice`), set this to the name of an `authChoiceModules`
  entry (e.g. `1_LDAP`) so that the server-to-server endpoints
  `/pam/authorize`, `/pam/userinfo` and `/pam/bastion-token` can route
  their `getUser` step through `Lib::Choice`. Leave empty when Choice
  auth is not used — behavior is unchanged.

## v0.2.1 - 2026-05-13

Touched plugins bumped to **0.2.1** in lockstep: `oidc-grant-management`
(new), `oidc-rar`, `oidc-resource-indicators`, `oidc-ciba`.

### oidc-grant-management (new)

- **Feature - FAPI Grant Management API** (OIDC Provider side):
  grants as durable first-class records, `grant_management_action`
  parameter (`create` / `update` / `replace`) on `/oauth2/authorize`,
  `grant_id` claim on token responses, REST endpoint at
  `/oauth2/grants/{grant_id}` (GET to query, DELETE to revoke; token
  cascade on revoke is best-effort in v1).

### oidc-rar

- **Refactor** - encode per-type rules as a JSON scalar option
  (`oidcRPMetaDataOptionsRARRules`) instead of a hash-of-X ctree
  container — aligns with the manager-builder constraint (PR #25).
- **Fix** - use array form for multiple ctree injections; the previous
  `target` field on the second entry was silently dropped, generating
  spurious `*Keys` ctrees (with `oidc-ciba`).

### oidc-resource-indicators

- **Fix** - encode RS scopes / rules as JSON scalars

### oidc-ciba

- **Fix** - use array form for multiple ctree injections (`target`
  field on second ctree entry was dropped, generating a spurious
  `_oidcRPMetaDataNodeCibaKeys` ctree).

### crowdsec-filters

- **New filter `llng/http-probing`** — catches scanners abusing
  OAuth2 / SSO redirect parameters (`state`, `redirect_uri`, `return`,
  `next`, `callback`, …) to probe for sensitive paths
  (`phpinfo.php`, `.env`, `wp-admin`, …). Threshold 2 hits / 30 s.

### LLNG 2.0.11 backport

- Direct link to Debian sources in `v2.0.11/README.md`.

### Tooling & docs

- **`llng-build-manager-files`** — reject plugin hash-of-X containers
  as ctree leaves; emit a clear error pointing at the bad node so
  refactors like `oidc-rar` / `oidc-resource-indicators` above can't
  regress silently (PR #24).
- **CI** — new `validate-overrides` job runs `llng-build-manager-files`
  on every plugin to catch malformed `manager-overrides/*.json` before
  release; pulls in `Regexp::Common` + `Mouse` test deps.
- **Docs** — new `OIDC.md` narrative (high-level OIDC plugin tour),
  `SPECIFICATIONS.md` brought up to date, `oidc-grant-management`
  README expanded.

## v0.2.0 - 2026-05-01

Touched plugins bumped to **0.2.0** in lockstep: `oidc-rar` (new),
`oidc-resource-indicators` (new), `oidc-acr-claims` (new), `oidc-par`,
`twake`.

### oidc-rar (new)

- **Feature - RFC 9396 Rich Authorization Requests** (OIDC Provider
  side): `authorization_details` parsing on `/oauth2/authorize`,
  persistence through code/refresh/AT sessions, echo in token
  responses + JWT AT, introspection, discovery advertisement.

### oidc-resource-indicators (new)

- **Feature - RFC 8707 Resource Indicators** (OIDC Provider side):
  `resource` parameter on `/oauth2/authorize` and `/oauth2/token`
  (`client_credentials` + refresh), per-RS scope rules
  (`oidcRPMetaDataOptionsRIScopeRules`), token binding (JWT `aud`,
  introspection, refresh).

### oidc-acr-claims (new)

- **Feature - RFC 9470 AS-side claims**: emit `acr` + `auth_time` on
  the JWT access token (mirrors core's ID-token mapping —
  `oidcServiceMetaDataAuthnContext` then `loa-<level>`). Per-RP opt-in
  via `oidcRPMetaDataOptionsAcrClaims`.

### oidc-par

- **Feature - forward `authorization_details` (RFC 9396)** through
  PAR sessions: added to the parameter allowlists in `pushAuthRequest`
  and `resolvePushedRequest`. Was previously dropped between
  `/oauth2/par` and `/oauth2/authorize`.

### twake

- **Refactor - dedicated bool activation flag**: replace the
  `keyTextContainer` condition (`twakeWellKnown`) with a real `bool`
  attribute (`twakeWellKnownActivation`); manager tree reorganised
  under a `wellKnown` node.

### crowdsec-filters

- Refresh trendy CVE URIs (snapshot 2026-04-27).

### Tooling & docs

- `llng-build-manager-files`: prefer `terser` over `uglifyjs` when
  both are available (PR #17).
- READMEs: clarify that `lemonldap-ng-store` is bundled with
  LLNG ≥ 2.24.0; LLNG 2.23.x users need the
  `linagora-lemonldap-ng-store` backport (built from `store/`).
- `plugin.json`: `author` field normalised.

## v0.1.20 - 2026-04-22

Touched plugins bumped to **0.1.20** in lockstep: `ssh-ca`, `pam-access`.
Hardening + perf release, plus a new local-test MCP toolchain that now
drives CI.

### ssh-ca

- **Enforcment - principal-source**: each `$var` in
  `sshCaPrincipalSources` must yield at most one principal token, but
  attribute values containing `,`, whitespace or CR/LF would split into
  multiple tokens downstream (whitespace is the template's own
  separator, `,` is `ssh-keygen -n`'s separator, CR/LF would poison
  audit logs).
- **Perf - pure-Perl SSH fingerprint**: each `/ssh/sign` was forking
  `ssh-keygen -l -E sha256` (with a tempdir + pubkey-on-disk) just to
  compute the SHA256 fingerprint — ~10–30 ms of fork/exec/cleanup per
  signature. Reimplemented with `Digest::SHA` + `MIME::Base64` (both
  LLNG core deps); verified bit-for-bit against `ssh-keygen` on
  `ssh-ed25519`, `ssh-rsa` and `ecdsa-sha2-nistp256` keys.
- **Perf - reuse decoded `_sshCerts`**: `sshCaSign` already decoded
  `userData->{_sshCerts}` once for the label-uniqueness check, then
  `_storeCertificate` re-ran `from_json` on the same blob. The decoded
  arrayref is now threaded through via a new `existing` named arg
  (one JSON parse saved per `/ssh/sign`, and the two decode paths can
  no longer disagree after an in-memory mutation).

### pam-access

- **Refactor - single SHA256 fingerprint validator**
- **Perf - one persistent-session load per `/pam/verify`**
  CLI-driven CI links them only when running pam-access's tests.

### Tooling — new local-test MCP server + CLI

- **`mcp/`** (new): Node.js toolchain that automates the plumbing to
  run a plugin's Perl test suite against a LemonLDAP::NG checkout.
  Two entry points share `lib.js`:
  - **`server.js`**: MCP server _(auto-loaded by Claude Code and other
    MCP-aware clients via `.mcp.json`)_.
  - **`cli.js`** _(`llng-plugins-test` npm bin)_: standalone CLI for
    humans and CI; `prove`'s exit code is propagated.
- **CI (`.github/workflows/test.yml`)** rewritten on top of
  `mcp/cli.js`

## v0.1.19 - 2026-04-21

Touched plugin bumped to **0.1.19**: `ssh-ca`. Multi-portal support
for the SSH CA (issue #9).

### ssh-ca

- **Feature - multi-portal KRL replication via message broker**: every
  revocation (self-revoke, admin revoke, resign-supersede path) is now
  also published as a `sshCaRevoke` event on the LLNG message broker.
- **Feature - stateless serial generation**: the per-node flock-based
  counter file is gone. Serials are now derived from `Time::HiRes`
  (µs-precision wall clock) plus a 3-digit random tail, with a
  per-process monotonic guard so intra-process collisions are
  impossible even on coarse/NTP-adjusted clocks.
- **Feature - `sshca-rebuild-krl` cron script**: ships in
  `scripts/sshca-rebuild-krl`. To be used in cron jobs.

## v0.1.18 - 2026-04-21

Touched plugin bumped to **0.1.18**: `json-file`. Store and CI improvements.

### json-file

- **Export all JSON attributes into the session**: `UserDB::JsonFile`
  now overrides `setSessionInfo` to push every attribute present in the
  JSON file into the session, instead of relying on the `exportedVars`
  mapping (which defaulted to `uid` / `cn` / `mail` only). The parent
  `Demo::setSessionInfo` is still called afterwards, so existing
  `exportedVars` / `demoExportedVars` mappings can still rename or
  shadow specific keys. Useful for DR setups where the JSON mirrors a
  rich LDAP profile and every field (admin flag, mailbox, service ids,
  ...) must be available without duplicating each name in
  `exportedVars`.

### Store / packaging

- **`authPlugin` declaration for auth modules**: a plugin's
  `manager-overrides/*.json` can now declare itself at the top level
  via an `authPlugin` object (with `k`, `v`, and a `roles` list among
  `authentication`, `userDB`, `passwordDB`) instead of manually
  appending to each core select. `llng-build-manager-files` fans the
  entry out to the relevant `authentication` / `userDB` / `passwordDB`
  selects, to `authChoiceModules` (nested `authenticationLevel`, etc.)
  and to `combModules`, with per-key dedup. `json-file` migrated to
  this mechanism, which also fills `authChoiceModules` so it now shows
  up under authChoice.
- **Conflict detection**: when two extension files declare the same
  `authPlugin` key with a mismatching label or role set, the
  rebuilder now warns the maintainer instead of silently dropping the
  second declaration (dedup still keeps the first-seen entry).

## v0.1.17 - 2026-04-20

Security hardening release (findings from `/security-review`). Touched
plugins bumped to **0.1.17** in lockstep: `pam-access`,
`oidc-device-authorization`.

### pam-access

- **Fix - `/pam/authorize` confused deputy (HIGH)**: the endpoint no
  longer trusts a `server_group` supplied in the request body when the
  new `pamAccessServerGroups` mapping (`client_id → group`) is
  configured. Enrolled servers can no longer claim another group's
  permissions. Unmapped clients are rejected with
  `PAM_AUTHZ_SERVER_GROUP_MISMATCH`. If the map is empty, the legacy
  body-controlled behaviour is preserved (with a one-shot warning log).
- **Fix - `/pam/bastion-token` impersonation (MEDIUM)**: the endpoint
  now refuses to mint a JWT for a user that has not recently
  interacted with pam-access on this portal. A `_pamSeen` marker is
  stamped in the user's persistent session when they generate a token
  via `/pam` or consume one via `/pam/verify`, and the marker is
  required (and fresh, per `pamAccessBastionMaxSeenAge`, default
  **1 week**) for `/pam/bastion-token` to succeed. Bastions remain
  responsible for only calling the endpoint for users they are
  actively proxying. New audit codes:
  `PAM_BASTION_TOKEN_UNKNOWN_USER`, `PAM_BASTION_TOKEN_STALE_MARKER`.
- **New config**: `pamAccessServerGroups`, `pamAccessBastionGroups`,
  `pamAccessBastionJwtTtl`, `pamAccessBastionMaxSeenAge` are now
  surfaced in the manager UI with EN/FR translations (previously the
  two bastion-group/TTL options were read at runtime but not
  documented / exposed).
- **Upgrade note**: after upgrade, any user who hasn't passed through
  `/pam` or `/pam/verify` in the last 7 days will be rejected by
  `/pam/bastion-token`. In the normal open-bastion flow this is fine
  (SSH login triggers `/pam/verify`), but admins with idle users can
  raise `pamAccessBastionMaxSeenAge` or set it to `0` to disable the
  age check.

### oidc-device-authorization

- **Fix - stored XSS in `/device` approval page (MEDIUM)**: `SCOPE`,
  `CLIENT_ID`, `USER_CODE`, and `MSG` now go through
  `ESCAPE="HTML"` in `device.tpl`. Before the fix, a malicious RP (or
  an attacker controlling the `scope` parameter of
  `POST /oauth2/device`) could plant HTML that would execute in the
  authenticated portal origin when a victim user approved the device.

### json-file

- **Fix** - do not put its parameters into authParams (special management)

### Docs

- Refreshed `plugins/pam-access/README.md` and
  `plugins/ssh-ca/README.md` to match the current endpoints, config
  parameters, request/response shapes, and fingerprint-binding
  workflow; cross-linked the two plugins.

## v0.1.16 - 2026-04-19

Touched plugins bumped to **0.1.16** in lockstep: `ssh-ca`, `pam-access`.

### ssh-ca

- **Key labels (mandatory, unique)**: the signing form now requires a
  human-readable name per key (e.g. `laptop-pro`). Labels must be unique
  within the user's active certificates; the same label can only reuse
  the same key fingerprint (re-signing). If omitted, the value falls
  back to the SSH public key's comment to remain compatible with
  pre-0.1.16 session records. The label is displayed in "My Certificates"
  next to the SHA256 fingerprint.
- **Dedup on re-signature**: signing the same SSH public key twice now
  replaces the previous record in the persistent session and revokes the
  superseded serial in the KRL. The list keeps a single entry per
  fingerprint.
- **User self-revocation**: new `POST /ssh/myrevoke` endpoint and per-row
  "Revoke" button in "My Certificates". Revoked serials are immediately
  published in the KRL.
- **Fix**: `sshca.js` referenced the unexported `translationFields`
  variable from `portal.js` and crashed with a `ReferenceError`,
  preventing "My Certificates" from rendering. Uses `window.translate()`
  now.
- **Sign response / mycerts**: expose `label` and `fingerprint` fields.

### pam-access

- **SSH fingerprint binding** (both `/pam/verify` and `/pam/authorize`):
  when the caller passes an optional `fingerprint` field, the plugin
  resolves the user's persistent session via `getPersistentSession`,
  confirms that an SSH CA certificate with that fingerprint exists, and
  rejects the request if it is missing, revoked, or expired. This binds
  a PAM token (and the associated authorization decision) to a specific
  SSH key even when the SSH server's KRL is stale, providing
  defence-in-depth for Open-Bastion. Matched `ssh_cert_label` and
  `ssh_cert_serial` are surfaced in the response (in `attrs` for
  `/pam/verify`, at the top level for `/pam/authorize`).
- The fingerprint input is trimmed and strictly validated against
  `SHA256:<base64>` before lookup; malformed values return HTTP 400 and
  emit a `PAM_AUTH_SSH_FP_MALFORMED` / `PAM_AUTHZ_SSH_FP_MALFORMED`
  audit entry so unbounded attacker-controlled input never reaches logs.

### Tests

- **ssh-ca** (270 tests total): label validation (mandatory + SSH-comment
  fallback), uniqueness 409, fingerprint round-trip, re-signature dedup
  with KRL publication, self-revocation flow (including 400 on
  already-revoked and 404 on unknown serial), cross-session persistence
  and per-user isolation.
- **pam-access** new `05-PamAccess-SshFingerprint.t`: `/pam/verify` and
  `/pam/authorize` paths without fingerprint (backward compat), with a
  matching fingerprint (accepted + cert details surfaced), with
  unknown / revoked / malformed fingerprints, and whitespace tolerance.

## v0.1.15 - 2026-04-19

No plugin source code changed in this release - plugin package versions
stay at **0.1.14**. Debian packaging only.

### Debian packaging

- **open-bastion-plugins** (new meta-package): pulls the LLNG plugins
  required by an open-bastion deployment (`pam-access`, `ssh-ca`,
  `oidc-device-authorization`, `oidc-device-organization`) plus
  `openssl` / `openssh-client`, and ships the
  `open-bastion-plugins-autoconfig` bootstrap helper.
- **open-bastion-plugins-autoconfig**: idempotent Perl helper that
  configures an LLNG instance for open-bastion (ACLs, virtual hosts,
  OIDC RP for the device flow, PAM-access / SSH-CA service options,
  `customPlugins` registration).

## v0.1.14 - 2026-04-18

All plugins modified by this release are bumped to **0.1.14** in lockstep:
`external-menu`, `fixed-logout-redirection`, `matrix-token-exchange`,
`oidc-ciba`, `oidc-device-authorization`, `oidc-device-organization`,
`oidc-federation`, `oidc-global-scopes`, `oidc-jar` (new),
`oidc-jarm`, `oidc-par`, `oidc-scope-applications`, `pacc`, `pam-access`,
`ssh-ca`, `twake`, `vault-conf-backend` (new).

### Store / packaging

- Store now understands an `autoload` field in `plugin.json` and drops a
  JSON rule into `/etc/lemonldap-ng/autoload.d/` instead of editing
  `customPlugins` when `--activate` is used.
- Ship the upstream `::Plugins::Autoloader` as part of the store
  package (back-port for LLNG < 2.24.0) and register it in
  `customPlugins` at `configure` time, so plugins installed from the
  store load automatically without any manual config edit.
- Autoload rules are now strictly conditional: each entry has a mandatory
  `condition` (same grammar as `@pList` keys) and `module` pair; the
  plugin loads only when the condition is truthy against the running
  configuration. Plugins without a natural trigger key (`reports`,
  `mail-autodiscover`) keep the `customPlugins` path with `--activate`.
- `llng-build-manager-files` now warns (instead of failing silently) when
  an `insert_after`/`insert_before` reference is missing, and both fall
  back to append-at-end.

### New plugins

- **vault-conf-backend**: LemonLDAP::NG configuration backend storing the
  LLNG configuration in OpenBAO / HashiCorp Vault via the KV v2 secret
  engine. Installs `Lemonldap::NG::Common::Conf::Backends::OpenBAO`
- **oidc-jar**: RFC 9101 (JWT-Secured Authorization Request) full profile on
  top of LLNG's OIDC Core request object support. Adds JWE decryption of
  request objects, hardened `request_uri` fetching (timeout / Content-Type
  / size), validation of `iss` / `aud` / `exp` / `nbf` / `iat` / `jti`
  claims (with anti-replay cache), RFC 9101 error codes, per-RP
  "require signed request object" enforcement, and advertises
  `request_object_*_values_supported` / `require_signed_request_object`
  in discovery.

## v0.1.13 2026-04-17

### New plugins

- **oidc-global-scopes**: define OIDC scopes globally for all relying
  parties, with optional claim-to-session-attribute mapping. Two new
  config parameters under OIDC Service > Scopes:
  `oidcServiceGlobalExtraScopes` (scope → claims) and
  `oidcServiceGlobalClaimMapping` (claim → session attribute).
  Claim resolution falls back from per-RP Exported Attributes to
  the global mapping, then to the identity. Requires LLNG ≥ 2.23.0.

### New companion Debian package

- **linagora-llng-crowdsec-filters**: ships a corpus of
  CrowdSec-compatible HTTP filters to
  `/var/lib/lemonldap-ng/crowdsec-filters/` for use with LLNG's
  `crowdsecFilters` option. Includes HTTP probing scenarios
  (`http-sqli-probing`, `http-xss-probing`), log4j / Jira / ThinkPHP
  CVE triggers, and curated `url_*` / `urlskip_*` block/skip lists.
  A scheduled workflow refreshes `http-cve-probing` weekly from
  CrowdSec's trendy CVE URIs feed. MIT-licensed content imported
  from crowdsec.net.

### Tests

- **oidc-global-scopes**: 39 tests (global scope enrichment,
  `allowOnlyDeclaredScopes` preservation, explicit claim mapping,
  identity fallback, per-RP declaration precedence, silent skip of
  unresolvable claims).

### Documentation

- Reference the `oidc-global-scopes` plugin and the
  `linagora-llng-crowdsec-filters` companion package in the main
  README.

## v0.1.12 2026-04-17

### Bug fixes

- **ssh-ca**: Fix signed keys not displayed in mycerts endpoint.
  `_storeCertificate` was reading existing certificates from
  `$req->sessionInfo` (not populated on auth route requests) instead of
  `$req->userData`, causing each new signing to overwrite the previous
  certificate list.
- **ssh-ca**: Fix RSA public key conversion when `Crypt::PK::RSA` lacks
  `export_key_openssh`. Falls back to `ssh-keygen -i -m PKCS8`.

### Improvements

- **ssh-ca**: Fix hardcoded key filename in post-signing instructions.
  Explain the `-cert.pub` naming convention instead.

### Tests (1048 total across 9 plugins)

- **ssh-ca**: 248 tests (public endpoints, signing, security, mycerts
  accumulation, cross-session persistence, admin listing, revocation, KRL)
- **pam-access**: 300 tests (token generation, device enrollment, verify,
  authorize with server groups and sudo rules, offline mode, bastion JWT)
- **oidc-ciba**: 17 tests (metadata, backchannel auth, poll/approve/deny,
  callback auth, ping mode, direct auth)
- **oidc-par**: 115 tests (server-side PAR, client-side PAR, private_key_jwt)
- **oidc-federation**: 52 tests (entity config, discovery, list, fetch,
  end-to-end federated RP enrollment)
- **oidc-jarm**: 17 tests (full JARM flow with response_mode=query.jwt)
- **pacc**: 40 tests (PACC metadata endpoint, disabled/no-servers states)
- **matrix**: 123 tests (online and offline Matrix token exchange)

### Documentation

- **ssh-ca**: Expanded README with full configuration, endpoint details,
  KRL management, and server-side SSH setup
- **captchetat**: Note AGPL-3.0 license in README
- Reference Open Bastion project in main README

### CI

- Install all sibling plugins (lib + templates) for each test job
- Override built-in LLNG modules with plugin versions
- Trigger push CI only on main (avoid duplicate runs on PRs)
- Add per-plugin apt build dependencies via plugin.json

## v0.1.11 - 2026-04-16

### Bug fixes

- **ssh-ca**: Fix "Route ssh redefined" warning. `addAuthRouteWithRedirect`
  was overwriting the `ssh` unauth route HASH (containing `/ssh/ca` and
  `/ssh/revoked` sub-routes) with a leaf CODE ref. Replace with explicit
  `addAuthRoute` + `addUnauthRoute` using `'*'` sub-routes, and chain all
  route registrations.
- **pam-access**: Fix "Conflict detected between 2 extensions" error.
  Same root cause: `addAuthRouteWithRedirect` set `pam` as a CODE leaf
  in unauth routes (for both GET and POST), then chained `addUnauthRoute`
  calls with POST sub-routes (`authorize`, `heartbeat`, etc.) conflicted
  with the existing CODE ref.

## v0.1.10 - 2026-04-13

### Improvements

- **ssh-ca**: Display user's existing certificates on /ssh page with
  status (active/expired/revoked). New `GET /ssh/mycerts` endpoint.
  List refreshes automatically after signing a new certificate.
- **pam-access**: Remove legacy `pamAccessServerGroups` configuration.
  Only `pamAccessSshRules` and `pamAccessSudoRules` are used now.

### Bug fixes

- **pam-access**: Fix token generation (missing POST /pam route).
- **Debian packages**: Fix portal translations not being merged at
  install time (replace Python3 with Perl in postinst scripts).
- **manager-overrides**: Fix ctree/tree paths for 8 plugins. Options
  now appear correctly in the Manager UI:
  - oidc-device-authorization, oidc-device-organization,
    oidc-scope-applications: insert into RP security options
  - oidc-jarm: insert JARM algorithms into RP algorithms section
  - oidc-par: insert PAR option into RP security options
  - oidc-ciba: insert CIBA option into RP advanced options
  - external-menu: fix tree path to advancedParams/portalRedirection
  - fixed-logout-redirection: fix tree path to advancedParams/forms

## v0.1.8 - 2026-04-13

### Improvements

- **pam-access**, **ssh-ca**: Replace MenuTab with standalone pages
  (`addAuthRouteWithRedirect` + `sendHtml`). Fixes incompatibility with
  `external-menu` plugin. Access control is now handled via portal
  `locationRules`. Remove `portalDisplayPamAccess` and `portalDisplaySshCa`
  configuration parameters.

## v0.1.7 - 2026-04-10

### Security

- Reject symlinks and hardlinks in plugin archives
- Sanitize archive and signature filenames from remote store index
- Validate Perl module names before `require` (prevent code injection)
- Validate `customPlugins` module names against `Lemonldap::NG::` namespace
- Replace shell-interpolated command execution with safe list-form calls
- Restrict `manager-overrides/` to JSON-only in `llng-build-manager-files`

## v0.1.6 - 2026-04-10

### New plugins (beta)

- **oidc-federation**: OpenID Connect Federation (server side). Entity
  Configuration endpoint, trust chain resolution, subordinate statement
  issuance, metadata policy enforcement, and automatic RP resolution via
  federation trust anchors.

## v0.1.5 - 2026-04-09

### New plugins (beta)

- **captchetat**: CaptchEtat captcha module - integrates the French government
  CAPTCHA service (PISTE platform) with OAuth2 authentication, image display
  and audio playback for accessibility.

## v0.1.4 - 2026-04-08

### New plugins (beta)

- **twake**: Twake integration - `.well-known/twake-configuration` endpoint
  and LDAP-based applicative account management.
- **oidc-scope-applications**: OIDC `applications` scope exposing the portal
  application menu in the userinfo response.
- **fixed-logout-redirection**: Force redirect to a fixed URL after logout,
  bypassing the default portal logout page.
- **external-menu**: Redirect authenticated users to an external URL instead
  of showing the portal menu (LLNG < 2.23.0, included in core after).

### New Debian packages

- **linagora-llng-build-manager-files**: backport of `llng-build-manager-files`
  with `--plugins-dir` support for LLNG < 2.23.0. Required when using plugins
  with manager-overrides on older versions.

### Changed

- Plugins use `Pre-Depends` on the store so dpkg triggers are registered
  before plugin files are installed
- Store rebuild now fails with actionable error when the Manager is installed
  but `llng-build-manager-files` is missing

## v0.1.3 - 2026-04-07

### New plugins (beta)

- **pacc**: PACC - Provider Automatic Configuration for Clients
  (draft-ietf-mailmaint-pacc). Provides `/.well-known/pacc.json` endpoint
  for mail client autoconfiguration (IMAP, SMTP, JMAP, CalDAV, CardDAV)
  with OAuth2 issuer info. Enhances OIDC dynamic registration for native
  clients and public clients.
- **oidc-par**: OAuth 2.0 Pushed Authorization Requests (RFC 9126).
  Provider-side PAR endpoint + client-side PAR support for remote OPs.
  Advertises PAR in OIDC discovery via `oidcGenerateMetadata` hook.
- **oidc-ciba**: OpenID Connect Client-Initiated Backchannel Authentication.
  Poll and ping delivery modes, external authentication channel, CIBA grant
  type on the token endpoint.
- **oidc-device-authorization**: OAuth 2.0 Device Authorization Grant
  (RFC 8628). Device code endpoint, user verification portal page, PKCE
  support.
- **oidc-device-organization**: Organization device ownership extension for
  RFC 8628. Tokens identify the client application instead of the approving
  admin. Requires oidc-device-authorization.
- **pam-access**: PAM access token generation and authorization for SSH/sudo.
  Portal interface, server-to-server endpoints, per-group SSH/sudo rules,
  heartbeat monitoring, offline mode.
- **ssh-ca**: SSH Certificate Authority. Portal interface for signing user
  SSH public keys, admin interface for certificate management and revocation,
  KRL support.

### Changed

- **oidc-jarm**: Use `oidcGenerateMetadata` hook to advertise JARM support
  in OIDC discovery (no core patch needed)
- `llng-build-manager-files`: `tree` now supports arrays for multiple
  insertions in a single manager-overrides file
- Debian repo: add `index.html` landing page

## v0.1.2 - 2026-04-01

### Added

- Debian repo

## v0.1.1 - 2026-03-26

### New plugin

- **json-file**: JSON file-based Auth/UserDB backend for development and
  testing (#2). Inherits from Demo, loads users, passwords and groups from
  a JSON file configured via Manager (`jsonFileUserPath`) or
  `LLNG_JSONUSERS` environment variable. Includes manager-overrides to
  add JsonFile to the authentication and userDB select dropdowns.

## v0.1.0 - 2026-03-24

Initial store release
