# OIDC RAR — Rich Authorization Requests (RFC 9396)

This plugin implements [RFC 9396 — OAuth 2.0 Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396)
on the LemonLDAP::NG OIDC Provider side.

It accepts an `authorization_details` JSON parameter on `/oauth2/authorize`,
validates it against a per-RP allowlist and an optional Perl rule, persists
the granted entries through the authorization_code and refresh_token flows,
and echoes them in the token response, the JWT access token, and the
introspection response. The supported types are advertised in the
`/.well-known/openid-configuration` document.

## What `authorization_details` looks like

A JSON array of objects, each carrying at least a `type` discriminator. The
shape of the remaining fields is type-specific (the spec deliberately does not
constrain it). Example for an open-banking payment initiation:

```json
[
  {
    "type": "payment_initiation",
    "instructedAmount": { "currency": "EUR", "amount": "100.00" },
    "creditorAccount": { "iban": "FR7612345...." },
    "creditorName": "Acme Corp"
  }
]
```

The client passes this URL-encoded on the authorize endpoint:

```
GET /oauth2/authorize?response_type=code&client_id=...&redirect_uri=...
    &scope=openid&state=...&authorization_details=%5B%7B...%7D%5D
```

## Installation

With `lemonldap-ng-store` (LLNG ≥ 2.25.0) or [linagora-lemonldap-ng-store](../../README.md#installation-with-debian-packages):

```bash
sudo lemonldap-ng-store install oidc-rar
```

Manually: copy `lib/` into your Perl `@INC` path, copy `manager-overrides/`
into `/etc/lemonldap-ng/manager-plugins.d/`, add
`::Plugins::OIDCRichAuthRequest` to _Custom plugins_, and run
`llng-build-manager-files`.

## Configuration

### Service-level (Manager → _OpenID Connect Service_ → _Security_)

| Parameter                              | Default | Description                                                                                                                  |
| -------------------------------------- | ------- | ---------------------------------------------------------------------------------------------------------------------------- |
| `oidcServiceAuthorizationDetailsTypes` | _empty_ | Global allowlist of accepted `type` values, comma-separated. Empty = no global restriction (per-RP allowlist still applies). |

### Per-RP

In **Manager → _OIDC Relying Parties_ → `<rp>` → _Options_ → _Security_** :

| Parameter                                          | Default | Description                                                                                                                                                                                                                         |
| -------------------------------------------------- | ------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `oidcRPMetaDataOptionsAuthorizationDetailsEnabled` | `0`     | Accept `authorization_details` from this RP. Required to trigger plugin autoload.                                                                                                                                                   |
| `oidcRPMetaDataOptionsAuthorizationDetailsTypes`   | _empty_ | Per-RP allowlist of `type` values, comma-separated. Empty = inherit global only.                                                                                                                                                    |
| `oidcRPMetaDataOptionsAuthorizationDetailsRules`   | _empty_ | JSON object `{"<type>": "<Perl expression>"}` of per-type rules; each rule is evaluated when an entry of the matching `type` is requested. Empty string = no rules. Invalid JSON denies all RAR requests for this RP (fail-closed). |

### Authorization model — three layers

Every requested `authorization_details` entry must clear all three:

1. **Type allowlist** — entry's `type` must be in
   `oidcServiceAuthorizationDetailsTypes` ∩
   `oidcRPMetaDataOptionsAuthorizationDetailsTypes`. Either set being empty
   means "no restriction at that level". Both empty means any type goes.
2. **Per-RP, per-type Perl rule** — if a rule is configured for the
   requested entry's `type` in
   `oidcRPMetaDataOptionsAuthorizationDetailsRules` (a JSON object
   `{type → perl_expr}`), it is evaluated in LLNG's sandbox
   (`Safe::reval`), with the user session attributes plus the magic
   variable `$detail` (full hashref of the entry). Truthy result grants
   the entry; falsy rejects it (whole authorize call fails). Types with
   no entry skip layer 2 (granted subject to layer 1). Invalid JSON or
   uncompilable rule = deny-all (fail-closed).
3. **User consent** _(optional, depending on the use case)_ — when
   `BypassConsent=0` for the RP, the plugin **forces the consent screen**
   whenever `authorization_details` are present: the stored consent records
   scopes only, so without this new details would be granted silently. The
   operator's consent template (`oidcGiveConsent.tpl` / `oidcConsents.tpl`)
   can display `RAR_DETAILS` (a pretty-printed JSON summary of the pending
   entries). The variable is **HTML-escaped before injection**
   (`HTML::Entities::encode_entities`), so it is safe to render verbatim
   inside `<pre>` / `<code>` without `ESCAPE=HTML`. Example template
   snippet:

   ```html
   <TMPL_IF NAME="RAR_DETAILS">
     <h4>Requested authorization details</h4>
     <pre><TMPL_VAR NAME="RAR_DETAILS"></pre>
   </TMPL_IF>
   ```

   With `BypassConsent=1`, layer 3 is skipped — authorization is entirely
   carried by layers 1 and 2.

## Two usage modes

RAR fits two quite different deployment patterns; pick the one that
matches your environment:

| Mode                 | Source of truth                                | `BypassConsent` | Typical context                                              |
| -------------------- | ---------------------------------------------- | --------------- | ------------------------------------------------------------ |
| **B2C / regulated**  | The end-user's informed consent on each call   | `0`             | PSD2 open banking, healthcare, anywhere the law requires it  |
| **B2B / enterprise** | The operator's policy (allowlist + Perl rules) | `1`             | Internal SSO, automation, B2B integrations, service accounts |

In B2C the user is the gatekeeper; the consent screen _is_ the policy.
In B2B the user is just identified; the policy is fully expressed in the
allowlist and rules, and the consent screen is unnecessary friction. The
plugin supports both: with `BypassConsent=1` it never forces a consent
screen; with `BypassConsent=0` it forces one whenever `authorization_details`
are present, and a `prompt=none` request carrying details then fails closed.

#### Example rules

In `oidcRPMetaDataOptionsAuthorizationDetailsRules` for an RP, JSON object
with key = `type` and value = Perl expression:

```json
{
  "payment_initiation": "$groups =~ /\\bbanking\\b/ and $detail->{instructedAmount}->{amount} <= 1000",
  "account_information": "$authenticationLevel >= 2"
}
```

## Where the granted details surface

| Location                            | Mechanism                                                                                                                               |
| ----------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------- |
| `/oauth2/token` JSON response       | Top-level `authorization_details` field                                                                                                 |
| JWT access token                    | `authorization_details` claim (only when LLNG issues structured/JWT access tokens for the RP)                                           |
| `/oauth2/introspect` response       | Top-level `authorization_details` field                                                                                                 |
| `/.well-known/openid-configuration` | `authorization_details_types_supported` array (union of all enabled RPs' allowed types, intersected with the global allowlist when set) |
| Refresh token grant                 | Persisted on the refresh session, re-emitted in the new token response                                                                  |

## Character encoding

`authorization_details` may arrive as raw UTF-8 or with `\u` escapes; both
yield the intended characters, and invalid UTF-8 is refused. Details stay
characters in the token response, introspection and session backends, and
are encoded as UTF-8 bytes only in the JWT payload. On LLNG <= 2.23.2 the
plugin also enables UTF-8 on the core JSON encoder, so non-ASCII details do
not trigger `Wide character in subroutine entry`. In the sessions, non-ASCII
details are stored as ASCII JSON, which no backend can alter.

## Limitations & known gaps (v1)

- **No token-endpoint scope-down.** The client cannot submit a sub-set of
  `authorization_details` at the token endpoint to narrow the grant
  (RFC 9396 §3, optional feature).
- **No type-specific structural validation.** The plugin checks the generic
  shape (array of objects, each with a `type` string) but does not validate
  type-specific fields. Combine the Perl rule + a per-type validator plugin
  if you need to enforce structure.
- **No client-side support yet.** This plugin is OP-only. A
  `OIDCRichAuthRequestClient.pm` for LLNG-as-RP is planned as a follow-up.
- **No dynamic registration support.** `authorization_details_types` in the
  client metadata at `/oauth2/register` is not honored. Add it via a custom
  `oidcRegisterClient` hook in your own plugin if needed.
- **Errors do not RFC-redirect.** A failed validation triggers a portal
  error page rather than a `error=invalid_authorization_details` redirect to
  the RP. Acceptable for v1; refining this requires `PE_SENDRESPONSE` with a
  custom redirect.

## Combining with PAR (RFC 9126)

Push `authorization_details` on `/oauth2/par` along with the other parameters;
the resulting `request_uri` carries it to `/oauth2/authorize`. A value added to
the URL is then ignored.

## Combining with request objects (RFC 9101)

When the client sends a `request` object or a `request_uri`,
`authorization_details` is read from this object only, as a JSON array or as a
string, and a value in the URL is ignored. This works with or without
[`oidc-jar`](../oidc-jar/).

## See also

- [RFC 9396 — OAuth 2.0 Rich Authorization Requests](https://www.rfc-editor.org/rfc/rfc9396)
- [LemonLDAP::NG OIDC hooks](https://lemonldap-ng.org/documentation/latest/hooks)
- [`oidc-par`](../oidc-par/) — Pushed Authorization Requests (RFC 9126)
