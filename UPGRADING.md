# Upgrading

What an operator has to do, or check, before deploying a given release. Only
releases that need something are listed; anything not mentioned here upgrades
by replacing the files.

The full list of changes is in [CHANGELOG.md](CHANGELOG.md) — this document is
the subset that requires a decision.

## Unreleased

- **twake**: `Crypt::URandom` is now required (Debian:
  `libcrypt-urandom-perl`). Install it before upgrading: without it, the
  plugin does not load and **the whole portal fails to start**.
- **twake**: application passwords issued by earlier versions were not drawn
  from a cryptographically secure generator and should be renewed: delete the
  accounts and create new ones. This includes the accounts created through the
  admin token API: they are hidden from the user's page, so delete and recreate
  them through that API. Deleting an account also removes its password from
  the user's aggregate entry (`uid=<mail>` under `twakeAppLdapBranch`); a
  failure of that step is only logged (`LDAP Delete error (Outlook)`), so check
  the logs. Accounts created under a former mail address of a user are not
  listed any more: check the entries of that address in the directory.
- **oidc-ciba**: the authentication level required by the RP
  (`oidcRPMetaDataOptionsAuthnLevel`, or `defaultAuthnLevel`) is now enforced.
  With the external authentication channel, set `oidcServiceCibaAuthnLevel` to
  the level an authentication through that channel is really worth. Left unset
  (`0`), **every RP that requires a level refuses the external channel**; with
  `defaultAuthnLevel` set, that means every CIBA RP without its own level. Once
  set, the parameter also changes the `acr` of the ID token and the
  `$authenticationLevel` seen by access and scope rules. Refresh tokens already
  issued are not affected: revoke them if some were obtained below the required level.
- **oidc-ciba**: `acr_values` now raises the required level, even if the RP
  requires none. A client sending a value mapped in
  `oidcServiceMetaDataAuthnContext` is refused when the user's session (direct
  approval) or `oidcServiceCibaAuthnLevel` (external channel) is below it.
  While that parameter is unset (`0`), every mapped value is refused on the
  external channel.
- **krb-provisioning**: with Choice or Combination, set
  `krbProvisioningBackends` to the backends that own the Kerberos principals
  (keys of the choices, or names of the Combination modules). While it is
  empty, **provisioning stops** and an error is logged at startup.
- **krb-provisioning**: with Choice or Combination, a password changed on the
  portal reaches Kerberos **only at the next password login**. Tell the users
  who only sign in by Kerberos SSO to sign in once with their new password:
  until then, `kinit` only accepts the old one. Nothing changes with a single
  backend, except that a change forced at login is taken into account when the
  user signs in just after.
- **krb-provisioning**: a custom authentication module must extend
  `Auth::_WebForm` to provision, and a custom user module `Main::UserDB`. The
  `Remote` authentication module no longer provisions.
- **krb-provisioning**: an empty `krbPrincipalAttribute` now means `uid`, no
  longer the login. It is the name of a session variable, with the same case,
  which must be in `exportedVars` or `ldapExportedVars` (`dbiExportedVars` for
  DBI): the LDAP attribute of the same name is no longer read. With
  Active Directory, which usually has no `uid`, export `sAMAccountName` and set
  the parameter to it. Users without the attribute are no longer provisioned: look
  for `KrbProvisioning: attribute` in the warnings.
- **krb-provisioning**: users whose `krbPrincipalAttribute` has **several
  values** are no longer provisioned, nor those whose value contains
  `multiValuesSeparator`. Give them a single-valued attribute.
- **krb-provisioning**: check that users **cannot write** this attribute (`uid`
  by default) in their own directory entry: it designates the principal whose
  key is set.
- **krb-provisioning**: sessions already open hold no principal name. A password
  changed there on the portal reaches Kerberos **only at the next password
  login**. Users who sign in by Kerberos SSO only have to open a new session
  before they change their password.
- **krb-provisioning**: a password changed in the session of another user
  (Impersonation, ContextSwitching) is no longer provisioned, nor in a session
  opened by StayConnected or AutoSignin, until the next password login. With the `Proxy`
  module, **provisioning stops** if `proxyAuthServiceImpersonation` is set.
- **krb-provisioning**: with Combination, a scheme that authenticates by LDAP
  and reads the user data elsewhere does not provision after the failure of
  another scheme, as in `[M and S, M] or [M, S]`.
- **oidc-ciba**: `issuerDBOpenIDConnectRule` now applies to CIBA. If it is
  restrictive, users it refuses no longer get tokens. With the external
  channel it sees the channel level as `$authenticationLevel`, and the request
  of the RP server in `$ip` or `$ENV{...}`. The user does not log in to the
  portal there: a rule on `$_auth`, for example, does not see the usual
  authentication module.
- **oidc-jar** needs the Perl module `LWPx::ParanoidAgent` (Debian package
  `liblwpx-paranoidagent-perl`). Install it before upgrading: without it,
  every `request_uri` is refused.
- **oidc-jar**: a `request_uri` on a loopback, private, link-local, shared
  (`100.64.0.0/10`) or other special address is now refused. If your Relying Parties publish
  request objects on internal hosts, set `oidcJarAllowPrivateHosts` to `1`,
  which removes the filtering for all of them. Hosts reachable only through
  IPv6 are not supported by the default agent either.
- **oidc-jar**, **oidc-federation**, **matrix**: the default agents do not use
  a proxy. `http_proxy` and `https_proxy` are ignored, so a portal that can only
  go out through a proxy gets a timeout or a connection error: `request_uri`,
  trust chains and Matrix tokens are then refused. With `PERL_LWP_ENV_PROXY`
  set, they are refused at once; this is new for **oidc-jar**, which used the
  proxy in that case. Either open a direct access, or:
  - **oidc-jar**: set `oidcJarAllowPrivateHosts` and keep `PERL_LWP_ENV_PROXY=1`
    in the environment of the portal;
  - **oidc-federation**: set `oidcFederationAllowPrivateHosts`, which uses
    `https_proxy`;
  - **matrix**: there is no such option, a direct access is needed.

  Both options remove the address filtering of the portal: refuse internal
  destinations on the proxy.
- **oidc-federation**, **matrix**: `192.0.0.0/24`, `198.18.0.0/15`,
  `240.0.0.0/4` and `168.63.129.16` are now refused. For an internal Matrix
  server there, use `oidcRPMetaDataOptionsTokenXMatrixInternalHosts`.
- **oidc-federation**: an entity identifier with a space, a control character
  or a non-ASCII character is refused: percent-encode them in the path, and use
  the punycode form (`xn--...`) of the host name.
- **oidc-jar**: request objects with a `zip` header are refused, encrypted or
  not. A Relying Party that compresses its JWE must stop doing so.
- **oidc-jar**: `lwpSslOpts` now applies to this download. Check that it
  suits the hosts of your `request_uri`.
- **oidc-federation**, **matrix**: hosts that are only reachable through IPv6
  are now always refused by the default agent; some could be reached before.
- **oidc-jar**, **oidc-federation**, **matrix**: `HTTPS_CA_FILE`,
  `HTTPS_CA_DIR` and `PERL_LWP_SSL_VERIFY_HOSTNAME` in the environment of the
  portal no longer turn the certificate or host name verification off. If you
  relied on that, set the CA in `lwpSslOpts` (`SSL_ca_file`). A
  `verify_hostname = 0` in `lwpSslOpts` is only honoured when none of these
  variables is set. The default agent now also uses the default CA of the
  system instead of `/etc/ssl/certs` only.
- **oidc-federation**, **matrix**: remote servers must answer without
  compression, which the portal now asks for. This only matters for a server
  that compresses its answers unconditionally.

## v0.7.5

- **oidc-federation**: a federated `redirect_uri` must now be `https` (or
  `http` on the loopback address). Move any internal federated RP still on
  plain `http` to `https` before upgrading, or its registration is refused.
  Stored entries from earlier releases keep working — the legacy `confKey` is
  still resolved, so no re-registration is needed.
- **oidc-grant-management**: revoking a grant now invalidates the refresh
  tokens issued under it; the client's next refresh gets `invalid_grant` and
  it must re-authorize. Access tokens already issued stay valid until they
  expire.
- **krb-provisioning**: if `krbPrincipalAttribute` is set, the attribute must
  be in `exportedVars`/`ldapExportedVars`; the principal is read from the
  resolved user entry, and provisioning is **skipped** (not fallen back to the
  typed login) when the attribute is unavailable. Leave it empty to keep using
  the login.
- **oidc-ciba**, **oidc-id-jag**: the login resolved from a hint / assertion
  subject is matched against `userControl`. The default `^[\w\.\-@]+$` is
  safe; if you set a custom `userControl`, **keep it anchored** — an unanchored
  pattern would let a crafted value through.
- **matrix**: a token exchange is refused when the login is not a valid Matrix
  localpart, and the client must be confidential. Check that the RP used for
  the Matrix bridge is not public and that its logins map to valid localparts.
- **store**: installing from a store now enforces the archive layout — a store
  can no longer ship a `.pm` manager component (JSON only), an install is
  refused unless the archive names the requested plugin and version, and a
  downgrade needs `--force`. Locally-authored `.pm` plugins are unaffected.

## v0.7.3

- **pacc** in strict mode (`paccStrictNativeClientOnly`, on by default)
  refuses native client registrations that carry `request_uris`, `jwks_uri`,
  `backchannel_logout_uri` or `frontchannel_logout_uri`, or a `logo_uri` that
  is not a plain http(s) URL. Such clients now get `400`. A native client
  that really needs these fields must be declared by an administrator.
- **reports** denies `/reports/*` until `reportsRule` is set: give it the
  users allowed to read the reports, for example `$groups =~ /\badmins\b/`.
  The Manager virtual host rules suggested before never applied to these
  portal routes and can be removed.
- **oidc-resource-indicators** binds a token to a resource server only when
  that RS lists the requesting client in the new option
  `oidcRPMetaDataOptionsRIAuthorizedRP` (configuration keys of the clients,
  separated by commas or spaces). The list is empty by default: **set it on
  every RP that has `oidcRPMetaDataOptionsEnableRI`**, otherwise its
  identifier silently disappears from the `aud` of every token, along with
  the scopes it declares in `oidcRPMetaDataOptionsRIScopes`, and the API
  rejects them. A client may still target itself without being listed.
  The RS access rule (`oidcRPMetaDataOptionsRule`) is now evaluated too,
  against the user, or against the client session with `$_oidc_grant_type`
  set to `clientcredentials` for the client credentials grant: an RS rule
  written for users must accept that grant type to serve machine-to-machine
  clients. Existing refresh tokens keep working, but their next access
  tokens lose any audience that the RS no longer accepts.
- **open-bastion-plugins-autoconfig**: earlier versions bootstrapped the
  `pam-access` RP with `oidcRPMetaDataOptionsAllowDeviceAuthorization = 1`
  and the scope rules `pam = 1`, `pam:server = 1`, and wrote no
  `pamAccessAllowedRps`. With that configuration **any SSO user can enroll a
  machine of their own as a server**, read any account's groups through
  `/pam/authorize`, and, once a rule exists for the `bastion` group, pose as a
  bastion to obtain SSH certificates for other users. On a portal set up that
  way:
  1. Set `oidcRPMetaDataOptionsAllowDeviceAuthorization` of the RP, and its
     `pam` and `pam:server` scope rules, to the rule of the users allowed to
     enroll servers, e.g. `inGroup("server-admins")`. Re-running the script
     does it: with `--server-admin-rule 'inGroup("server-admins")'`, or
     without, which sets `0` and closes enrollment until you choose the
     rule. The script only replaces values equal to `1` (or `0` when a rule is
     given); an expression you wrote is kept. Enrolled servers keep working:
     the rule is only checked when a new device is approved.
  2. Set `pamAccessAllowedRps` to the RPs your hosts are enrolled under. The
     script does not add it to an existing deployment: from then on, a host
     can no longer declare a bastion group in its request, so each bastion
     needs a `client_id` of its own mapped in `pamAccessServerGroups`. Enroll
     the bastions under such an RP first, or their hops stop; this changes
     their bastion id, so update `allowed_bastions` on the backends too.
  3. Closing enrollment does not evict a host already enrolled: review the
     hosts enrolled while it was open (the refresh-token sessions of the RP)
     and revoke those no server administrator approved.
  4. Follow the checklist the script now prints on every run:
     `pamAccessServerGroups`, `allowed_bastions` on every backend, and the
     optional `pamAccessRequireFingerprint` (only when every host logs users
     in with SSH certificates: it refuses token-mode and desktop logins) and
     `pamAccessBastionCertPinSourceAddress`.
- **linagora-lemonldap-ng-store** (the `lemonldap-ng-store` backport for
  LLNG < 2.24.0) now defaults to `gpgVerify = required`: `install` only
  accepts an archive signed by the key recorded for its store. `optional`
  still accepts an unsigned archive or a store without a recorded key, but
  no longer a bad signature or a signature by another key. To keep the old
  behaviour for a store that does not sign, set `gpgVerify = optional` in
  the `[store]` section of `lemonldap-ng.ini`.
- Store keys now live in one keyring per store, under
  `<cacheDir>/keyrings/` (`/var/lib/lemonldap-ng/store/keyrings/` by
  default), instead of root's default GnuPG keyring. Existing stores need
  nothing in the usual case: on the first `install` or `verify`, the key
  whose fingerprint `add-store` recorded is copied, by that fingerprint,
  from root's GnuPG keyring (or from `gpgKeyring`, which is otherwise no
  longer read) into the store keyring. If that fails, or if the store has no
  recorded fingerprint (the key download failed at `add-store` time),
  `install` refuses and asks to re-register the store:

  ```bash
  sudo lemonldap-ng-store remove-store https://linagora.github.io/lemonldap-ng-plugins/
  sudo lemonldap-ng-store add-store https://linagora.github.io/lemonldap-ng-plugins/
  ```

  Installed plugins are kept. With `required`, `add-store` refuses a store
  whose key cannot be imported.
- Store URLs are compared without trailing slashes. A fingerprint recorded
  under `https://…/` is now found, so the pin is enforced for stores added
  with the URL as documented; the state file is rewritten with the
  canonical URLs on the next change.
- An installed plugin is reinstalled, upgraded and checked from the store
  it was installed from only. Use `install --store=URL` to move it to
  another store. A plugin name published by two configured stores is not
  installed without `--store=URL`.
- `lemonldap-ng-store verify` exits with status 1 when the signature fails
  (or, with `required`, when there is none), and checks it against the
  store keys only (`--store=URL` to pick one).

## v0.7.2

- **twake** refuses a user-supplied `HIDDEN__` account name: the prefix is
  reserved for the token API, and hidden accounts now count towards the
  five-account limit. A user whose applications created accounts through the
  token API can therefore get `Too many accounts` while fewer than five are
  listed; those accounts are only visible to the API and must be removed
  through it.
- **mail-autodiscover** accepts only a dot-atom local part and a DNS domain:
  no comments, no quoted local part, no non-ASCII or single-label domain.
  Invalid values get `%EMAILADDRESS%`.
- **oidc-ciba** applies `oidcRPMetaDataOptionsRule` and the scope rules on
  every path, and refuses public clients. A rule based on
  `$_oidc_grant_type` must accept `ciba`.
- **oidc-grant-management** supports `grant_management_action` on the
  authorization code flow only: implicit and hybrid requests that carry it
  are now refused. `/oauth2/grants/{id}` needs a real client authentication,
  and a public client must present a credential that is verified: a
  registered secret or a signed assertion (`client_secret_jwt`,
  `private_key_jwt`). A client certificate is refused for a public client.
- **oidc-jar** refuses a `request_uri` that answers with a redirect or a
  compressed body: only a 2xx answer is read, and the body must not use a
  `Content-Encoding` other than `identity` or a transfer coding other than
  `chunked`. A server that compresses regardless of `Accept-Encoding:
  identity` now gets `invalid_request_uri`.
- **oidc-id-jag** ID Token subjects assert only the consented scope, or
  `openid` when no consent is recorded. A client-credentials access token can
  no longer be used as `subject_token`.
- **oidc-par** keeps a pushed request usable for a consent round-trip: the
  PAR session is removed when the authorization response is produced, not at
  resolution. A `request_uri` remains single-use once the code or tokens are
  issued. `oidcServicePushedAuthExpiration` must cover the time spent on the
  consent page (default 60 s), because the session has to exist when the form
  is submitted.
- **oidc-rar** forces the consent screen when `authorization_details` are
  present and the RP does not bypass consent. A `prompt=none` request that
  carries details now fails closed, and every request with details shows the
  consent page. Granting details requires a consent token bound to the
  relying party and to those details, issued when the page is rendered: a
  bare `confirm=1` or a signed request object cannot skip the screen. As
  consent is then present, an RP that sends `offline_access` with details
  gets a refresh token where it used to get none (OIDC Core section 11).
- **oidc-global-scopes** / **oidc-scope-applications**: a scope added to the
  authorization URL no longer comes back when the pushed (PAR) or signed
  request, or the ID-JAG assertion, does not carry it. A global scope that
  `oidcRPMetaDataScopeRules` refuses stays refused.
- **oidc-resource-indicators** refuses a `resource` on refresh that was not
  granted at `/authorize` (`invalid_target`, HTTP 400). Clients that widened
  the audience on refresh must request the resource during the authorization.
  A refresh token whose grant stores no audience list (for example one issued
  by `oidc-ciba`) cannot add a resource on refresh, and a token exchange that
  sends `resource` is refused the same way instead of adding that audience
  unchecked.
- **pacc** (when `paccEnabled`) accepts any port on a loopback redirect URI
  declared on an RP, at the authorization endpoint: an RP declaring
  `http://127.0.0.1/` now also accepts `http://127.0.0.1:56170/`. This applies
  to existing RPs too. Require PKCE on such RPs, or set
  `paccLoopbackAnyPort = 0` to keep exact matching. Run
  `llng-build-manager-files` to show the new option in the Manager.
- **oidc-par**, **oidc-jarm**, **oidc-rar** and **oidc-grant-management**
  must be updated together: `oidc-par` calls `processJarmRequest` on a loaded
  `oidc-jarm` and replays the RAR and grant-management hooks on a resolved
  request, and `oidc-grant-management` calls `enforceRules` on a loaded
  `oidc-rar` (it refuses to record `authorization_details` when `oidc-rar` is
  too old).

## v0.7.1

Mostly input validation: the plugins below refuse what they used to accept.
Check these points before upgrading; the rest upgrades by replacing the files.

1. **`matrix-token-exchange` now sends every Matrix server through
   `LWPx::ParanoidAgent`**, listed or not. An internal Matrix server must be
   added to `oidcRPMetaDataOptionsTokenXMatrixInternalHosts` on its Relying
   Party, and a portal that reaches Matrix only through an HTTP proxy can no
   longer use listed servers (`LWPx::ParanoidAgent` ignores
   `lwpOpts`/`env_proxy`). New runtime dependency
   `liblwpx-paranoidagent-perl`. See the
   [plugin README](plugins/matrix/README.md#upgrading-from-07x).
2. **`pacc` native registration now needs dynamic registration.**
   `paccAllowNativeClientRegistration` only filters clients; it no longer
   opens the registration endpoint. Set
   `oidcServiceAllowDynamicRegistration = 1` (or `2` for public clients), and
   note that `paccAllowNativeClientRegistration = 0` now really refuses
   loopback clients. See the [README](plugins/pacc/README.md).
3. **`oidc-ciba` only accepts user hints it can verify.** `login_hint` and
   the `id_token_hint` `sub` must resolve through the local user backends,
   `login_hint_token` is refused, and `id_token_hint` needs an asymmetric
   signature, this issuer and the requesting client as audience. The RP
   `sub` must be the login attribute. With `Auth = Choice`, set
   `oidcServiceCibaChoice`. See the
   [README](plugins/oidc-ciba/README.md#validation).
4. **`oidc-federation` fetches are blocked on private addresses** unless
   `oidcFederationAllowPrivateHosts = 1`, and the new
   `oidcFederationFetchTimeout`, `oidcFederationResolutionTimeout` and
   `oidcFederationCacheTTL` bound and cache resolutions. Trust chains are
   stricter (statement links, `exp`, configured anchor keys) and federated
   registration goes through `oidcRegisterClient`. New runtime dependency
   `liblwpx-paranoidagent-perl`. See the
   [README](plugins/oidc-federation/README.md#trust-chain-resolution).
5. **`json-file` ignores runtime attributes declared in the user file**
   (`_*`, `groups`, `hGroups`, `ipAddr`, `UA`, `authenticationLevel`); use
   the `groups` object for group membership. A malformed file or group now
   disables the backend at init instead of dying on each login. See the
   [README](plugins/json-file/README.md#json-file-format).
6. **`reports` CSV files changed**: every field is quoted, and values
   starting with `=`, `+`, `-`, `@`, a tab or a CR are prefixed with `'`.
   Consumers must accept quoting and that apostrophe. See the
   [README](plugins/reports/README.md#csv-format).
7. **`custom-functions.uuid()` hashes unflagged Latin-1 strings as UTF-8**,
   so UUIDs computed from such input change. ASCII, UTF-8 bytes and decoded
   characters are unchanged. See the
   [README](plugins/custom-functions/README.md#uuidvalue-namespace).

## v0.7.0

`matrix-token-exchange` refuses exchanges it used to accept, and adds an
option. Check the points below before upgrading.

1. **An empty `oidcRPMetaDataOptionsTokenXAuthorizedMatrix` now accepts no
   Matrix server**, even when the RP is also the caller. Fill the list for
   every RP that must accept the exchange.
2. **A public Relying Party can no longer be the target of an exchange.** Give
   the Matrix server a confidential client (with a secret), or keep the
   exchange disabled for that RP.
3. **An exchange towards another Relying Party needs the caller in its
   `oidcRPMetaDataOptionsTokenXAuthorizedRP`**, as for LLNG token exchange.
   Add the caller to every target RP that accepted cross-RP exchanges before.
4. **`oidcRPMetaDataOptionsTokenXMatrixUser=mail` changes the user lookup**
   from `user` to `user@domain.tld`, so `LDAPFilter` must also match `mail`.
   Without this option, only list Matrix servers whose users share the `uid`
   namespace of the user database.
5. **`*` is only honoured with the mail mapping**, and only safe when each
   mail domain's Matrix server is run by whoever runs its mailboxes. A public
   Matrix server with open registration on `domain.tld` would get tokens for
   every `user@domain.tld`.
6. **New runtime dependency `LWPx::ParanoidAgent`** (Debian:
   `liblwpx-paranoidagent-perl`), used for servers accepted through `*`.

## v0.6.0

The security audit of the open-bastion SSO chain (ssh-ca, pam-access, the
device grant). **This round changes behaviour operators may rely on.**

> **`pam-access` 0.6.0 requires open-bastion 0.7.0 or later** — note 6.

> **Start here.** Note 10 is the only change in this release that can take a
> fleet down, and it does so silently, hours after the switch is flipped.

1. **SSH CA administration denies until configured.** `/ssh/admin`,
   `/ssh/certs` and `/ssh/revoke` answer 403 while `sshCaAdminRule` is unset;
   set it (e.g. `inGroup('ssh-admins')`). Per-user endpoints are unaffected.
2. **RSA below 2048 bits and `ssh-dss` are no longer signed** (HTTP 400). Add
   `dss` to `sshCaAllowedKeyTypes` or lower `sshCaMinKeyBits` to keep them.
   FIDO2 `sk-*` keys, previously refused, now sign.
3. **The PAM scope is matched exactly** (`pam`, `pam:server`): an RP granted
   `pam-prod` or `x-pam` loses `/pam/*`. Check `oidcRPMetaDataScopeRules`.
4. **Malformed ssh-ca inputs answer 400** instead of being coerced:
   `validity_days`, `limit`/`offset`, revocation `reason`.
5. **The device-grant audit records carry `user_code_hash`**, not `user_code`,
   wherever the code is still live. The value is `hmac_sha256_hex(code, key)`,
   so it cannot be recomputed from a code without the portal secret. SIEM
   rules keyed on that field need updating. The `pamAccessRequireFingerprint`
   refusal also has its own codes now, `PAM_AUTH_SSH_FP_REQUIRED` /
   `PAM_AUTHZ_SSH_FP_REQUIRED`, instead of sharing the malformed ones.
6. **`/pam/bastion-token` is gone** (deprecated, superseded by
   `/pam/bastion-cert`). Any caller still using it gets a 404; its
   `pamAccessBastionJwtTtl` and `pamAccessBastionMaxSeenAge` settings are
   removed. Its `probe: true` mode — the only way for a server to read its own
   portal-assigned id — is replaced by `POST /pam/whoami`; `ob-bastion-id`
   needs its URL changed and nothing else, the `bastion_id` field is kept.
   Two fields of the probe response do not come back: `probe: true`, and a
   `server_group` that used to be present unconditionally (`/pam/whoami`
   returns it only when `pamAccessServerGroups` maps the caller). Neither is
   read by `ob-bastion-id`, which takes `.bastion_id` alone; they show up only
   in its `--verbose` dump of the raw body.
7. **A bastion voucher minted without an SSH fingerprint now lives 15 minutes**
   instead of 12 hours (`pamAccessBastionVoucherUnboundTtl`), and
   `/pam/bastion-cert` refuses to mint when `pamAccessBastionCertPinSourceAddress`
   is set but the observed address is unusable.

8. **`/ssh/sign` is rate-limited and capped** (`sshCaSignMaxPerHour` 20/h,
   `sshCaMaxCertsPerUser` 20). Deployments that legitimately sign more must
   raise them or set them to `0`. Re-signing a key you already hold does not
   count against the certificate quota.
9. **The ssh-ca POST routes require `Content-Type: application/json`** and
   refuse a foreign `Origin`. Clients already sending the documented content
   type are unaffected.
10. **Do not set `pamAccessRequestSigningMode` to `required` yet.** The gate
    covers all six `/pam/*` endpoints; the open-bastion client signs two of
    them. `required` would refuse `/pam/heartbeat`, which is how every
    enrolled host renews its access token — invisible when you flip the
    switch, then the whole fleet at once when those tokens expire. Stay on
    `optional` until the client signs heartbeat and bastion-cert.

Not breaking, but opt-in and worth doing: `pamAccessAllowedRps` binds `/pam/*`
to your PAM relying parties and stops a host from declaring itself a bastion
(#50). Empty by default; a warning says so once per worker.

Not breaking, but worth knowing: enabling `pamAccessHeartbeatRequired` makes
`/pam/heartbeat` an operational dependency; the new device-grant bounds are
Manager validations that only bite on the next save, with runtime floors
meanwhile.

## v0.5.1

- **Minimum supported LemonLDAP::NG is 2.23.2.**
