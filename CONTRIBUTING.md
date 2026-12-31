# Contributing

Thanks for helping improve the LemonLDAP::NG plugins collection! This
file explains how to set up a local testing environment for a plugin —
both by hand and via the MCP server shipped with this repo.

Every plugin is a standalone Perl bundle that ships its own `lib/`,
`t/`, templates and assets. Running its test suite requires grafting
those files into a live LemonLDAP::NG checkout so that `prove` can see
them alongside the core modules.

Four of them — `pam-access`, `ssh-ca`, `oidc-device-authorization` and
`oidc-device-organization` — are developed in the
[open-bastion](https://github.com/linagora/open-bastion) repository, under
`llng/plugins/`, and reach this one through the `open-bastion` submodule.
Change them there, not here; this repository still builds and publishes them.

## One-time setup

Initialise the `open-bastion` submodule first: the four plugins it carries
live in `open-bastion/llng/plugins/`, and nothing below sees them otherwise.

```sh
git submodule update --init --recursive
```

Install the Node.js tooling once (the MCP server + the standalone CLI
share the same core and both need this):

```sh
cd mcp
npm install
```

Node.js **18 or later** is required. No system-wide install is
performed — everything lives under `mcp/node_modules/` (git-ignored).

The first run of any test command will:

1. Shallow-clone LemonLDAP::NG into `.llng-test/lemonldap-ng/`
   (git-ignored). Override with the `LLNG_REPO_URL` env var if you need
   a fork or a specific mirror.
2. Run `make common` inside that checkout (needed because the `Common`
   component uses autosplit modules that live under `blib/lib/`).

After that, every subsequent prepare reuses the same clone, so only the
symlinks change between runs.

## Testing without AI — CLI

The CLI `mcp/cli.js` wraps the exact same operations the MCP server
exposes. Call it directly from anywhere in the repo:

```sh
./mcp/cli.js list                      # list plugins (plugins/ + open-bastion submodule)
./mcp/cli.js test  ssh-ca              # prepare + prove in one go
./mcp/cli.js prepare ssh-ca            # just graft the plugin into LLNG
./mcp/cli.js execute ssh-ca            # just run prove (prepare must have happened)
./mcp/cli.js execute ssh-ca -- t/01-SSHCA-mycerts.t   # run one specific .t
./mcp/cli.js clean ssh-ca              # remove that plugin's symlinks + un-merge translations
./mcp/cli.js clean                     # clean every plugin (keeps the LLNG clone)
./mcp/cli.js clean-all                 # nuke .llng-test/ entirely
```

Prepare / test options:

| Flag           | Meaning                                                                                                                                                              |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--ref <tag>`  | Clone LLNG at a specific git ref (tag or branch). If the ref can't be reached, falls back to the default branch. Changing ref between runs wipes the previous clone. |
| `--skip-make`  | Skip `make common` on repeat runs                                                                                                                                    |
| `--no-deps`    | Don't auto-resolve `plugin.json:depends`                                                                                                                             |
| `--with a,b,c` | Also link extra plugins (lib + assets only; their tests are not linked)                                                                                              |
| `--quiet`      | Non-verbose `prove`                                                                                                                                                  |
| `--junit <dir>`| Also write a JUnit report in `<dir>` (or to the given `.xml` path); see below                                                                                         |

If you prefer a shorter name, `npm install` also registers the CLI as
`llng-plugins-test` — symlink it or add `mcp/node_modules/.bin` to
your `PATH`.

These commands look a plugin up under `plugins/`, then under
`open-bastion/llng/plugins/` (`pluginDir()` in `mcp/lib.js`), so the four
carried by the submodule behave like the others once it is initialised.

### What it does, step by step

Running `test ssh-ca` is equivalent to doing this by hand:

```sh
# 1. Clone LLNG (shallow) — only the first time
git clone --depth 1 https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng.git \
         .llng-test/lemonldap-ng
cd .llng-test/lemonldap-ng

# 2. Build the Common blib tree
make common

# 3. Symlink plugin sources into the LLNG tree
ln -s $PWD/../../plugins/ssh-ca/lib/Lemonldap/NG/Portal/Plugins/SSHCA.pm \
      lemonldap-ng-portal/lib/Lemonldap/NG/Portal/Plugins/SSHCA.pm
# ... same for every .pm, .tpl, .js, .t

# 4. Merge the plugin's language keys into the portal's en.json / fr.json
#    (additive — core keys are never overwritten)

# 5. Run prove in the correct component dir
cd lemonldap-ng-portal
prove -v -I. \
      -I../lemonldap-ng-common/blib/lib \
      -I../lemonldap-ng-handler/lib \
      -I../lemonldap-ng-manager/lib \
      -I../lemonldap-ng-portal/lib \
      t/01-SSHCA-mycerts.t t/02-SSHCA-admin.t
```

The CLI just automates all of this and tracks the merged translation
keys in `.llng-test/state/<plugin>/translations.json` so that `clean`
can un-merge them without losing LLNG's core strings.

## JUnit reports for certification evidence

A test definition is not evidence that the test ran. Pass `--junit` to
`test` or `execute` to also write a JUnit XML report next to the prove
output:

```sh
./mcp/cli.js test ssh-ca --junit test-results
```

The report is named after the plugin, the LLNG ref, the commit under test
and the run timestamp, for example:

```text
test-results/junit-ssh-ca-llng-v2.23.4-de24354-20261104T143005Z.xml
```

A `-dirty` marker is inserted when the working tree had uncommitted
changes. Inside the XML, the `<properties>` block records the full repo
commit, the LLNG ref, the open-bastion submodule commit, whether the tree
was dirty, and the CI run URL when available. One `<testsuite>` holds each
`.t` file and one `<testcase>` each TAP test result, so a dossier can point
at either level.

`--junit` forces verbose mode (the report needs the TAP stream) and runs
the `.t` files one at a time to get a per-file status and duration.

In CI, every matrix job uploads its report as the
`junit-<plugin>-<ref>-<commit>` artifact for debugging. The `Test Plugins`
workflow also runs on `v*` tags; a tag run collects all reports into a
single `junit-evidence-<tag>-<commit>.zip` archive (containing
`MANIFEST.txt`, `FILES.txt` and `SHA256SUMS`), creates the GitHub release
for the tag if it does not exist yet, and attaches the archive to it. The
release is only published when the test and validation jobs succeeded: a
failed run still produces the per-matrix artifacts, but no release. The
release asset is the durable copy to cite in a certification dossier; it
is not subject to Actions artifact retention.

## Testing with AI — MCP server

The repo ships a `.mcp.json` at its root. If you run an MCP-aware
client (Claude Code, Cursor, …) from this directory, it auto-discovers
the `llng-plugins` server and exposes six tools: `list-plugins`,
`prepare-test`, `execute-test`, `clean-test`, `clean-all`, `test`.

From there you just ask:

> test the ssh-ca plugin

and the agent runs `prepare-test` + `execute-test`, inspects any
failures, and can iterate.

Don't forget the one-time `cd mcp && npm install` — without it the
MCP server cannot start.

### Picking between the two

| You're…                                             | Use                                         |
| --------------------------------------------------- | ------------------------------------------- |
| writing code in your editor, running tests yourself | the CLI (`./mcp/cli.js …`)                  |
| asking an AI agent to fix / extend a plugin         | the MCP server                              |
| writing a CI pipeline                               | the CLI (exit codes propagate from `prove`) |

Both talk to the same `lib.js`, so results are identical.

## Plugin layout

The tooling understands the following plugin directory structure:

```
plugins/<your-plugin>/
├── plugin.json           # metadata (name, version, depends, …)
├── lib/
│   └── Lemonldap/NG/
│       ├── Common/...     -> linked into lemonldap-ng-common/blib/lib/
│       ├── Portal/...     -> linked into lemonldap-ng-portal/lib/
│       ├── Handler/...    -> linked into lemonldap-ng-handler/lib/
│       └── Manager/...    -> linked into lemonldap-ng-manager/lib/
├── t/                    # .t files + optional subdirs like t/lib/
├── portal-templates/      # *.tpl, typically under bootstrap/
├── portal-static/         # JS/CSS under common/...
├── manager-static/        # optional, if you extend the manager UI
├── manager-templates/     # optional, manager HTML templates (*.tpl)
├── portal-translations/   # {en,fr,…}.json — additive merge into static/languages/
├── manager-overrides/     # not linked by the test tooling
└── README.md
```

The "primary" component for running tests is chosen by scanning the
plugin's `.pm` files (priority: `Portal > Handler > Manager > Common`).
Tests are linked into, and `prove` runs from, that component's
directory.

## Dependencies between plugins

Three distinct fields in `plugin.json` describe dependencies; don't
confuse them:

| Field           | Semantics                                                                                                                                             | Consumed by                                                                    |
| --------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `depends`       | **Runtime** plugin deps shipped with the package — the plugin's own code `use`s them.                                                                 | Our tooling (to graft them into the test tree), and future package installers. |
| `test_depends`  | **Test-time only** plugin deps — the test suite activates them, but the plugin's runtime code doesn't need them. Never exposed to package installers. | Our tooling (CLI + MCP) only.                                                  |
| `build_depends` | **Debian/apt packages** (e.g. `libnet-dns-perl`) required to build or run the tests. Not plugins.                                                     | CI workflow's `apt-get install` step.                                          |

Example — `pam-access` activates `::Plugins::OIDCDeviceAuthorization`
and `::Plugins::SSHCA` from its test fixtures, but its shipped module
doesn't depend on them:

```json
{
  "name": "pam-access",
  "test_depends": ["oidc-device-authorization", "ssh-ca"],
  …
}
```

Example — `oidc-device-organization` wraps `oidc-device-authorization`
at runtime, so users who install it must also get the other plugin:

```json
{
  "name": "oidc-device-organization",
  "depends": ["oidc-device-authorization"],
  …
}
```

`depends` is walked transitively (deep chain), and applies to every
plugin linked during `prepare`. `test_depends` is only honoured for
the **primary** plugin being tested — fixture plugins don't drag in
their own test fixtures.

Only the primary's `t/` is linked — dependencies contribute runtime
code (lib + templates + translations), not test suites.

Use `--with foo,bar` (CLI) or `with: ["foo", "bar"]` (MCP) to add
plugins that aren't formally declared as dependencies.

## Cleaning up

Cleaning is safe and idempotent:

- `clean <plugin>` — only removes that plugin's symlinks and un-merges
  its translation keys. Other plugins and the LLNG clone are kept.
- `clean` — every plugin, clone kept.
- `clean-all` — deletes `.llng-test/` entirely. Next run re-clones.

Both the clone and any state files live under `.llng-test/`, which is
in `.gitignore` — nothing from the test environment ever leaks into a
commit.

### After a system perl upgrade

The `Makefile` MakeMaker writes in `lemonldap-ng-common/` hardcodes the
paths of the perl that generated it, and depends on that perl's
`Config.pm` to regenerate itself. When the system perl moves on (say
5.40 → 5.42) the clone would be stuck on:

```
make[1]: *** No rule to make target '/usr/lib/.../perl/5.40/Config.pm',
         needed by 'Makefile'. Stop.
```

`prepare` / `test` now detect that (the `PERL_ARCHLIB` recorded in the
Makefile no longer matches the running interpreter), drop the stale
`Makefile` and `blib/`, and let `make common` rebuild them. Nothing to
do by hand — and `clean-all` remains the bigger hammer.

## Continuous integration

The GitHub Actions workflow in `.github/workflows/test.yml` runs on
top of the very same CLI. For each plugin it reads `plugin.json:llng_compat`
and builds a test matrix:

| `llng_compat`                              | Refs tested                                                                                           |
| ------------------------------------------ | ----------------------------------------------------------------------------------------------------- |
| `>=X.Y.Z` and tag `vX.Y.Z` exists          | **both** `vX.Y.Z` and the LLNG default branch (catches regressions between release and HEAD)          |
| `>=X.Y.Z` and the tag is not yet published | default branch only                                                                                   |
| `<X.Y.Z` and tag `vX.Y.Z` exists           | `vX.Y.Z` only — the default branch is **skipped** (plugin declares it doesn't support newer versions) |
| no `llng_compat`                           | default branch only                                                                                   |

Ranges (`>=A, <B`) are supported — each bound contributes its own tag
to the matrix, and a satisfied `<` still removes the default branch.

The default branch is resolved at run time from the upstream repository
(`git ls-remote --symref … HEAD`) and used as the job label — it was
`v2.0` historically, that branch is gone and it is now `master`, i.e. the
**next major development line**. Because a breaking change there would
otherwise redden every pull request until each plugin has been adapted,
default-branch jobs are `continue-on-error`: they are an early-warning
signal, and only the released-tag jobs gate a merge. Their failures are
still visible in the run summary — check them before blaming your patch.

If `discover` cannot read the upstream refs (after 5 attempts), it fails
rather than guessing which tags exist.

#### What a pull request runs

A push to `main` or a `v*` tag always runs everything (tags feed the
release evidence). A pull request only runs the jobs its changes can
affect; `discover` computes this with `mcp/affected.js` from the diff
between the merge commit and its first parent:

| Changed path                                              | Runs                                                              |
| --------------------------------------------------------- | ----------------------------------------------------------------- |
| `*.md`, `mcp/test/`                                       | nothing                                                           |
| `.github/workflows/test.yml`, `mcp/` (except `mcp/test/` and `mcp/*.md`) | everything (decided by `discover` itself, not by `affected.js`) |
| `plugins/<name>/`, `open-bastion/llng/plugins/<name>/`    | `<name>` and every plugin whose dependency closure contains it    |
| `open-bastion` (submodule bump), `.gitmodules`            | every plugin of the submodule (and dependents), override lint     |
| any `manager-overrides/`                                  | manager-overrides lint                                            |
| `store/`                                                  | store tests (`store/scripts/llng-build-manager-files`: also lint) |
| `debian/`                                                 | autoconfig tests                                                  |
| anything else (`rpm/`, `crowdsec-filters/`, ...)          | nothing                                                           |

The closure is the one `prepare` builds: `depends` transitively, plus
`test_depends` for the plugin under test only. An inter-plugin dependency
that is not declared in `plugin.json` is therefore invisible to the
selection and a breakage would only show on `main`: declare `depends` /
`test_depends`. A plugin whose dependencies cannot be resolved (for
example a dependency was removed) is always selected, so that its own job
reports the error. The mcp unit tests and the translation check always run.

Each matrix job does the same thing a contributor does locally:

```sh
cd mcp && npm install --no-audit --no-fund
./mcp/cli.js prepare <plugin> [--ref <tag>]
# (CI installs LLNG's build deps from debian/control + plugin.build_depends)
./mcp/cli.js execute <plugin>
```

Exit code from `prove` propagates all the way up, so a failing test
fails the job.

Jobs run on GitHub-hosted runners (`ubuntu-latest`), unless the
`CI_RUNNER` repository variable holds the label of self-hosted runners.
`v*` tags and pull requests from forks stay on GitHub-hosted runners.
For forks this is only a default, since a pull request can edit
`runs-on`: maintainers must check the changes under `.github/workflows/`
before approving a run from an external contributor.

By default jobs run directly on the runner. A plugin
that needs a dependency the Ubuntu runner lacks can set
`plugin.json:ci_container` to a container image (e.g. `"debian:trixie"`);
its matrix is then routed to a separate job that runs the same steps
inside that container. Example — `krb-provisioning` needs
`libauthen-krb5-admin-perl`, which is absent from Ubuntu 24.04 but present
on Debian:

```json
{
  "name": "krb-provisioning",
  "build_depends": ["libauthen-krb5-admin-perl"],
  "ci_container": "debian:trixie"
}
```

## Environment overrides

| Variable            | Default                                                |
| ------------------- | ------------------------------------------------------ |
| `LLNG_REPO_URL`     | `https://gitlab.ow2.org/lemonldap-ng/lemonldap-ng.git` |
| `LLNG_PLUGINS_ROOT` | the repo root (parent of `mcp/`)                       |

Set these if you need to test against a private fork or a
non-standard layout.

## Writing a new plugin

1. Create `plugins/<your-plugin>/` with the layout above.
2. Drop your Perl modules into `lib/Lemonldap/NG/<Component>/...`.
3. Put tests under `t/` — they will be linked into
   `lemonldap-ng-<primary>/t/`, so `use lib 't/lib';` and similar
   patterns work out of the box.
4. `./mcp/cli.js test <your-plugin>` and iterate.
5. `./mcp/cli.js clean-all` before committing if you want a clean
   working tree (not strictly required — `.llng-test/` is ignored).

### Manager overrides and `test` / `keyTest`

New attributes declared in `manager-overrides/*.json` may restrict the
accepted values with `test` (value) and `keyTest` (key of a
`*Container` / hash attribute). Write them as plain regexp **strings**;
`llng-build-manager-files` compiles them to `qr//` before handing them
to `Build.pm`:

```json
"oidcServiceGlobalExtraScopes": {
  "type": "keyTextContainer",
  "keyTest": "^[\\x21\\x23-\\x5B\\x5D-\\x7E]+$"
}
```

This compilation step is mandatory: `Manager::Conf::Parser::_execTest()`
only accepts a regexp ref, a code ref or a hash ref, so a string left
as-is in the generated `Manager/Attributes.pm` makes every configuration
save die with

```
Malformed test for <attribute>/<key>: only regexp ref or sub are accepted (type "")
```

An invalid regexp is reported at build time. `.pm` overrides can use
`qr//` (or a subroutine, which JSON cannot express) directly.

### What a JSON override may hold

`Build.pm` writes parts of the overrides in Perl, JavaScript and JSON files.
`lemonldap-ng-store` (at install time) and `llng-build-manager-files` check that
the content of a JSON override does not become code in these generated files,
nor breaks them.

**This does not make an override harmless**: it can set default values of the
configuration, including those that name modules or hold expressions. Only
install plugins and stores you trust.

This is accepted:

| Content                                                                                                                                   | Accepted                                                                                  |
| ----------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------- |
| `constants`                                                                                                                               | names `PE_[A-Za-z0-9_]+`, integers of 9 digits at most                                    |
| names of attributes and ctrees, `type`; `title` (required), leaves, `form` and `nodes_filter` of the nodes                                | ASCII letters, digits and `_`, not starting with a digit. The displayed text is in `lang` |
| `default`, `select`, `msgFail`, `keyMsgFail`, `help`, `get`, `template` (keys included), `help` of the nodes, `k` and `v` of `authPlugin` | any text without `"`, `\`, line break, control character nor `__KEY__`; no JSON boolean   |
| `test`, `keyTest`                                                                                                                         | a subset of the Perl regexps, see below                                                   |
| `documentation`, `lang`, any other field                                                                                                  | anything but an infinite number (`1e999`): only written in JSON files                     |

`Build.pm` removes the quotes of some texts. So, in the values above, `true` and
`false` can't be the key of an object, and the last value of an object (in the
order of the keys: `v` in a `select` option) can't be a number with leading
zeros (`"007"`) or non-ASCII digits.

Regexps are written in printable ASCII and may use:

- literals, classes, quantifiers, alternatives, `(...)`, `(?:...)`, `(?i:...)`,
  `(?=...)`, `(?!...)`, `(?<=...)`, `(?<!...)`;
- `$` as an anchor only (at the end, or before `)` or `|`), else `\$`;
- `\@`, or `@` just before `\`, `[` or `]`;
- a backslash before a punctuation character, `\d \s \w \h \v \b` and their
  uppercase forms, `\R \A \z \Z \t \n \r \f`, `\xHH` and `\x{HHHH}`. Not `\c`,
  `\N`, `\Q`, `\p{...}` nor the backreferences.

The function `json_extension_error` does this check. If you change it, change
its two copies: `store/t/05-store-overrides.t` compares them. When a new version
of `Build.pm` writes another field in a generated file, add it there.
