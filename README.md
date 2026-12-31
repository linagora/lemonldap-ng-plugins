<p align="center">
  <a href="https://linagora.com"><img src="linagora.png" alt="LINAGORA" width="300"></a>
</p>

# [LINAGORA](https://linagora.com)'s plugins for Lemonldap::NG

[Lemonldap::NG](https://lemonldap-ng.org/) is the leader SSO in France and one of the best Open-Source SSO in the world.

[LINAGORA](https://linagora.com) is member of [Lemonldap::NG Team](https://lemonldap-ng.org/professionalservices.html) since 2007 and actively continues to contribute.

Several of these plugins power [**Open Bastion**](https://github.com/linagora/open-bastion), an open-source SSH bastion that relies on LemonLDAP::NG for centralized authentication and authorization. In particular, the pam-access, ssh-ca, oidc-device-authorization, and oidc-device-organization plugins provide the PAM integration, SSH certificate signing, and server enrollment used by Open Bastion.

This repository contains:

- [Plugins for `lemonldap-ng-store`](#lemonldapng-plugins)
- [LTS files](#lemonldapng-long-term-support-lts)

See also:

- the [list of specifications (RFCs, OIDC, SAML, CAS…) implemented](SPECIFICATIONS.md) by LLNG core and by the plugins published here;
- the [OpenID Connect & OAuth 2.0 narrative documentation](OIDC.md) — what core LLNG ships, what these plugins add, FAPI 2.0 alignment, deployment guides;
- the [upgrade notes](UPGRADING.md) — what a release requires you to do or check before deploying it.

## Lemonldap::NG plugins

These plugins target LemonLDAP::NG ≥ 2.24.0 (some also run on older versions, see `llng_compat` in their `plugin.json`) and are packaged for [`lemonldap-ng-store`](https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng/-/issues/3580) _(bundled with LLNG ≥ 2.25.0; for older versions install the [`linagora-lemonldap-ng-store`](#installation-with-debian-packages) backport built from the [`store/`](store) directory of this repository)_ and published as a [store](https://linagora.github.io/lemonldap-ng-plugins/). They are also available as [Debian packages](#installation-with-debian-packages).

### Installation with `lemonldap-ng-store`

```bash
# Register this store
sudo lemonldap-ng-store add-store https://linagora.github.io/lemonldap-ng-plugins/

# List available plugins
lemonldap-ng-store list

# Install a plugin
sudo lemonldap-ng-store install <plugin-name>
```

Every archive of this store is signed. `add-store` imports the store key
into a keyring of its own and records its fingerprint (trust on first use);
`install` then requires a signature by that key. `gpgVerify = required` (in
the `[store]` section of `lemonldap-ng.ini`) is the default of the
`linagora-lemonldap-ng-store` backport; set it explicitly with any other
`lemonldap-ng-store`. With the backport, an installed plugin stays bound to
the store it came from, and a plugin name published by two configured
stores needs `--store=URL`. Upgrading the backport from 0.7.2 or earlier:
see [UPGRADING.md](UPGRADING.md#v073).

### Plugin activation: autoload vs. `customPlugins`

Most plugins in this store ship an `autoload` rule. Each rule is the JSON
equivalent of one `condition => module` pair of LLNG's static
`Portal::Main::Plugins::@pList`: both **`condition`** and **`module`** are
mandatory, and the plugin is loaded **only when the condition is truthy**
against the running configuration — exactly as the core plugin list does.

What happens at install time depends on whether the
[`Autoloader`](https://lemonldap-ng.org/documentation/latest/plugincustom.html#autoload-directory)
plugin is loaded by your portal:

- **With Autoloader loaded** (default in LLNG >= 2.25.0, or when
  `::Plugins::Autoloader` is present in `customPlugins` — the
  `linagora-lemonldap-ng-store` backport deb adds it automatically for
  LLNG < 2.25.0): nothing else to do. `lemonldap-ng-store install <plugin>`
  drops the rule into `/etc/lemonldap-ng/autoload.d/`, and the portal
  loads the plugin on next reload as soon as the condition (typically an
  RP/OP option or a global config key) becomes truthy. `--activate` is a
  no-op and is ignored when the plugin ships an autoload rule.
- **Without Autoloader**: run
  `sudo lemonldap-ng-store install <plugin-name> --activate` (or edit
  `customPlugins` yourself) — the installer appends the plugin module
  name to the LLNG `customPlugins` configuration key.

A few plugins in this store (e.g. `reports`, `mail-autodiscover`) do not
have a natural "on/off" configuration key, so they do not ship an
`autoload` rule — for these, `--activate` (or a manual `customPlugins`
edit) remains the only activation path. See each plugin's README for the
exact condition used.

### Quick try with Docker

The [`yadd/lemonldap-ng-*`](https://github.com/guimard/llng-docker) Docker
images (tags `latest` or `>= 2.22.2`) ship with `linagora-lemonldap-ng-store`
pre-installed, this store pre-registered, and `::Plugins::Autoloader`
enabled by default. Installing any plugin is a one-liner, no
`customPlugins` edit needed:

```bash
docker run --rm -it -p 80:80 yadd/lemonldap-ng-full:latest
# then, inside the container:
lemonldap-ng-store list
lemonldap-ng-store install oidc-par
# …then toggle the feature in the Manager (e.g. enable PAR on an RP) and
# reload the portal — the plugin autoloads because its condition is now truthy.
```

Available images include `lemonldap-ng-full`, `lemonldap-ng-portal`,
`lemonldap-ng-manager`, etc. (see the
[docker-compose examples](https://github.com/guimard/llng-docker#docker-compose-examples)).

### Manual installation

See doc of wanted plugin.

### Installation with Debian packages

All plugins are also available as Debian packages. A [Debian repository](https://linagora.github.io/lemonldap-ng-plugins/debian) is published alongside the store.

```bash
# Import the GPG key
curl -fsSL https://linagora.github.io/lemonldap-ng-plugins/store-key.asc \
  | sudo gpg --dearmor -o /usr/share/keyrings/linagora-llng-plugins.gpg

# Add the repository
echo "deb [signed-by=/usr/share/keyrings/linagora-llng-plugins.gpg] https://linagora.github.io/lemonldap-ng-plugins/debian stable main" \
  | sudo tee /etc/apt/sources.list.d/linagora-llng-plugins.list

# Install plugins
sudo apt update
sudo apt install linagora-lemonldap-ng-plugin-json-file
```

The Manager rebuild is triggered only once via dpkg triggers, even when installing multiple plugins simultaneously.

> **LLNG < 2.25.0:** the `linagora-lemonldap-ng-store` package is available in this repository and provides `lemonldap-ng-store` for older LemonLDAP::NG versions. It is pulled automatically when needed.

> **LLNG 2.23.0 to 2.23.3:** these releases write the `test` / `keyTest` regexps of manager overrides to `Manager/Attributes.pm` as plain strings instead of `qr//`, which makes every configuration save fail with `Malformed test`. Install `linagora-llng-build-manager-files`, which ships the fixed upstream script. It also generates the metadata of the [new-manager](plugins/new-manager) backport (on every 2.23.x) and retires itself with LemonLDAP::NG 3.0:
>
> ```bash
> sudo apt install linagora-llng-build-manager-files
> ```

### Available plugins

Four of them — `pam-access`, `ssh-ca`, `oidc-device-authorization` and
`oidc-device-organization` — are developed in the
[open-bastion](https://github.com/linagora/open-bastion) repository, under
`llng/plugins/`, and reach this one through the `open-bastion` submodule. They
are published from this store like the others.

| Plugin                                                       | Description                                                | Status |
| ------------------------------------------------------------ | ---------------------------------------------------------- | ------ |
| [matrix-token-exchange](plugins/matrix)                      | Matrix federation token exchange for OIDC relying parties  | stable |
| [reports](plugins/reports)                                   | Session and browser usage reports (CSV)                    | stable |
| [mail-autodiscover](plugins/mail-autodiscover)               | SMTP/IMAP autodiscover for Outlook and Thunderbird         | stable |
| [json-file](plugins/json-file)                               | JSON file-based Auth/UserDB backend for dev/test           | stable |
| [pam-access]                                                 | PAM access token generation and authorization for SSH/sudo | beta   |
| [ssh-ca]                                                     | SSH Certificate Authority                                  | beta   |
| [krb-provisioning](plugins/krb-provisioning)                 | On-the-fly Kerberos principal provisioning from SSO logins | alpha  |
| [twake](plugins/twake)                                       | Twake well-known endpoint and applicative accounts         | beta   |
| [fixed-logout-redirection](plugins/fixed-logout-redirection) | Force redirect to a fixed URL after logout                 | beta   |
| [external-menu](plugins/external-menu)                       | Redirect authenticated users to an external menu URL       | beta   |
| [custom-functions](plugins/custom-functions)                 | Extra `customFunctions` for rules, macros and headers      | beta   |
| [ldap-rest](plugins/ldap-rest)                               | Password change and registration through ldap-rest         | alpha  |
| [new-manager](plugins/new-manager)                           | New (React) manager interface, backported to LLNG 2.23     | beta   |
| [lang-mn](plugins/lang-mn)                                   | Mongolian (mn) translation of the portal                   | beta   |

#### OIDC extensions

| Plugin                                                         | Description                                               | Status |
| -------------------------------------------------------------- | --------------------------------------------------------- | ------ |
| [pacc](plugins/pacc)                                           | PACC — Provider Automatic Configuration for Clients       | beta   |
| [oidc-jarm](plugins/oidc-jarm)                                 | JARM — JWT Secured Authorization Response Mode (RFC 9207) | beta   |
| [oidc-par](plugins/oidc-par)                                   | Pushed Authorization Requests (RFC 9126)                  | beta   |
| [oidc-jar](plugins/oidc-jar)                                   | JWT-Secured Authorization Request (RFC 9101)              | beta   |
| [oidc-ciba](plugins/oidc-ciba)                                 | Client-Initiated Backchannel Authentication (CIBA)        | beta   |
| [oidc-device-authorization]                                    | Device Authorization Grant (RFC 8628)                     | beta   |
| [oidc-device-organization]                                     | Organization Device Ownership for Device Auth             | beta   |
| [oidc-scope-applications](plugins/oidc-scope-applications)     | Portal application menu in OIDC userinfo                  | beta   |
| [oidc-federation](plugins/oidc-federation)                     | OpenID Connect Federation (server side)                   | beta   |
| [oidc-global-scopes](plugins/oidc-global-scopes)               | Global OIDC scopes and claim mapping for all RPs          | beta   |
| [oidc-id-jag](plugins/oidc-id-jag)                             | Cross-App Access — Identity Assertion JWT (ID-JAG)        | alpha  |
| [oidc-refresh-rule](plugins/oidc-refresh-rule)                 | Check the RP access rule when a refresh token is used     | beta   |

### Companion Debian packages

Extra Debian-only packages published in the same APT repository, for use
outside the `lemonldap-ng-store` workflow:

| Package                          | Description                                                                                                                                                                                                 |
| -------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `linagora-llng-crowdsec-filters` | [CrowdSec-compatible HTTP filters](crowdsec-filters) for `crowdsecFilters` — scanners, admin probes, CVE exploit signatures. Installs to `/var/lib/lemonldap-ng/crowdsec-filters/`. Requires LLNG ≥ 2.23.2. |

## Lemonldap::NG Long Term Support by LINAGORA (LTS)

Here are the Lemonldap::NG "LTS" versions:

| Version         | Community LTS | [Debian](https://www.debian.org) LTS[^1] | Limit[^2]     |
| --------------- | ------------- | ---------------------------------------- | ------------- |
| _<s>2.0.11</s>_ | ❌[^2]        | ❌[^2]                                   | _<s>2026</s>_ |
| 2.16.x          | ✅            | ✅[^3]                                   | 2028          |
| 2.21.x          | ✅            | ✅[^3]                                   | 2030          |

- [LTS community files](https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng/-/releases) for 2.16.x and 2.21.x

## License and copyright

Copyright: 2024-2026 [LINAGORA](https://linagora.com)

Following [Lemonldap::NG](https://lemonldap-ng.org/) License, all files here
are released under **GPL-2+ license**, unless specified:

> These files are free softwares; you can redistribute it and/or modify
> it under the terms of the GNU General Public License as published by
> the Free Software Foundation; either [version 2](./LICENSE), or (at your option)
> any later version.
>
> This program is distributed in the hope that it will be useful,
> but WITHOUT ANY WARRANTY; without even the implied warranty of
> MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
> GNU General Public License for more details.
>
> You should have received a [copy of the GNU General Public License](./LICENSE)
> along with this program. If not, see http://www.gnu.org/licenses/.

[^1]: [Official Debian repository](https://tracker.debian.org/pkg/lemonldap-ng)

[^2]: Possible extension via [LINAGORA's OSSA](https://linagora.com/ossa)

[^3]: Supported by LINAGORA inside Debian community

[pam-access]: https://github.com/linagora/open-bastion/tree/main/llng/plugins/pam-access
[ssh-ca]: https://github.com/linagora/open-bastion/tree/main/llng/plugins/ssh-ca
[oidc-device-authorization]: https://github.com/linagora/open-bastion/tree/main/llng/plugins/oidc-device-authorization
[oidc-device-organization]: https://github.com/linagora/open-bastion/tree/main/llng/plugins/oidc-device-organization
