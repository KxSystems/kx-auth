# Changelog

All notable changes to kx.auth and kx.rbac are recorded here. Each release is tagged `vX.Y.Z` on GitHub, and
its release notes are that version's section below.

## [Unreleased]

## [0.5.2] - 2026-12-18

The first release as conda packages.

### Added

- **conda packages.** `q-kx-auth` and `q-kx-rbac` install the modules from anaconda.org's `kx` channel, at
  one version. Installing `q-kx-rbac` brings the matching `q-kx-auth`. See [docs/install.md](docs/install.md).
- A `module.yml` in each module's folder, the entries KX's module index reads, and `GLOSSARY.md`, the
  modules' terms.

### Fixed

- **The `kx rbac` CLI keeps three envelope promises its reference makes**.
  `check`/`explain` with a `*` resource and `--resource` is refused with exit 2, as with `--ctx`; it used to
  drop the wildcard and answer for the named resources alone. A denied `check`/`explain` now carries a
  top-level `reason`, and text mode prints `denied: <reason>`. With `--json`, a usage error argparse catches
  (an unknown flag, a missing argument) prints one `{status, reason}` envelope instead of nothing.
- `kx.rbac` decisions no longer fail on a q secondary thread. `applicable` wrote its memo (`memo`,
  `memoVersion`) on every miss, and q refuses a global assignment off the main thread, so a check made inside
  a `peach` worker (a gateway fanning out work) signalled `noupdate: . memo`. Off the main thread the memo is
  now read but not written: a hit is served, a miss recomputes without caching, and a stale memo is bypassed.
  On the main thread nothing changes. A threaded miss scans `grantStore`, which costs about the same as a
  memo hit up to a few thousand grants, about 8 microseconds at 10,000 and 80 at 100,000 (measured on one
  core), so a very large grant store may need attention (a grouped attribute on `grp`, or a warmed memo).
- `activateHttp` now also wraps `.z.pm`, the handler for PUT, DELETE and every method other than GET and
  POST, when one is installed. Before, those requests skipped identity assertion: on a `kx.rest` host they
  ran as the proxy's own login with the `x-kx-principal` header ignored, and the duplicate-header refusal
  did not fire. With no `.z.pm` installed, nothing changes and q still answers those methods with 501.
- A scalar (rank-3) policy that answered something other than a boolean (`0n`, `1`, a string) was read as an
  **allow**, including at the assert gates. It now signals `kx.auth: the installed policy answered type …
  where a boolean was expected`. If your policy returned an integer, return `1b` or `0b`.
- A policy could widen a declared axis through a general list, a string, a table or a dict, and `entitled`
  could hand back a resource it was never asked about. Those axis values, and non-symbol `resources`, are now
  refused by name. An empty axis value is still accepted.
- The kx.auth reference corrects four places where it disagreed with the code.

### Changed

- `kx` and `kx.*` are reserved context keys, as `kx.*` already is for resources. `scope` and `explain` refuse
  them. A key such as `kxTrace` is unaffected.
- **The docs moved to the repo's `docs/`.** One install guide, `docs/install.md`, replaces the two under
  `modules/kx/*/docs/`, and each module's reference is now `docs/auth/reference.md` and
  `docs/rbac/reference.md`. The installed modules no longer carry a `docs/` folder.
- The GitHub repo no longer has a release workflow: releases are made from KX's CI.

## [0.5.1] - 2026-10-01

### Changed

- The envoy-gateway demo pulls the KDB-X q image from the KX developer portal (`portal.dl.kx.com`)
  when it is not present locally, instead of exiting and asking you to pull it.

## [0.5.0] - 2026-09-30

First public release. Two peer q modules and a CLI that let a kdb+ process act on behalf of an end user
authenticated upstream, by a trusted gateway, proxy or application, with every decision default-deny.

The version starts at 0.5.0 to match the rest of the `kx-auth` family: the modules, the `kx-auth-cli`
package and `kx-auth-core` share a version number.

### Included

- **`kx.auth`**: identity assertion over qIPC and behind an HTTP gateway, one canonical principal shape
  for both, and the default-deny Subject/Action/Resource seam (`authorize`, `entitled`, and `scope` for
  context and obligations). Also declared enforcement through aimeta `@authorize` annotations and an
  opt-in perimeter gate.
- **`kx.rbac`**: the policy engine behind the seam. One `(grp;act;res)` grant table with segment-wise
  cover, atomic `apply`/`replace` transactions, remote administration, `explain`/`verify`, and
  persistence as native kdb data. A decision costs about 3 µs whatever the policy size, and a
  many-resource request is answered in one pass.
- **The `kx auth` CLI** (`kx-auth-cli` on PyPI): token acquisition, RFC 8693 exchange, identity
  assertion, and `kx rbac` policy administration over qIPC or HTTP.
- **Demos**: a local qIPC walkthrough that runs in one command, and an HTTP topology with Keycloak,
  Envoy and KDB-X in Docker.
- **Agent skills**: guidance for writing policy and operating the CLI.

### Known limitations

- Pre-1.0: the module exports, the principal shape, the grant schema, the store format and the CLI's
  contracts can still change.
- No package distribution: the modules install by copying or symlinking onto the module path.
- The CLI's dependency `kx-auth-core` is a 0.5.0 beta until its final release.
