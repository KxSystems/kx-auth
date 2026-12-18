# AGENTS.md

Guidance for coding agents working on the `kx.auth` and `kx.rbac` modules and the `kx auth` CLI.

## What this is

`kx.auth` is a q module for **identity assertion** on kdb+, plus the **default-deny authorization seam** a
deployment plugs its policy into. `kx.rbac` is the peer policy engine behind the seam. `kx-auth-cli` is the
`kx auth` CLI, which acquires the tokens q refuses to parse. The connection logs in as a service account
(`.z.pw`); the end user is asserted on it afterwards and never logs in to kdb+. q does no token parsing and
no crypto. The concepts are in [docs/AUTHORIZATION.md](docs/AUTHORIZATION.md), the terms in
[GLOSSARY.md](GLOSSARY.md), the decisions in [docs/adr/](docs/adr/).

The modules are in `modules/kx/`, the CLI in `packages/kx-auth-cli/`, agent guidance in `skills/`.

## Contracts

- **Each `export` dict is a public contract.** A surface change updates
  [docs/auth/reference.md](docs/auth/reference.md) or [docs/rbac/reference.md](docs/rbac/reference.md) in
  the same commit.
- **`scope` is the one decision path**; `authorize` and `entitled` are shortcuts over it. No second route,
  and no sibling installer for `setPolicy`: one slot, either rank. A policy narrows only an axis the caller
  declared, so `authorize` stays boolean. `kx.auth` owns no axis vocabulary beyond `resources`
  ([ADR 0010](docs/adr/0010-context-and-obligations.md)).
- **A context-aware policy allows the control-plane triples on an empty context**: `assert` on
  `kx.identity`, `admin` on `kx.rbac`, `eval` on `kx.q`. Their gates can't declare a context, and three are
  the repair path ([ADR 0002](docs/adr/0002-control-plane-viability.md)).
- **`kx.*` is reserved**, as a resource root and as context keys (`ctxFault`). A host must not use it.
- **`promote` is the one canonicalisation authority and the shape contract.** qIPC's `bind` and HTTP's
  `fromJson` both go through it. A principal of the wrong shape is refused by name
  (`kx.auth: malformed principal: <field> …`). Extend `promote`; never shape a principal elsewhere.
- **`kx.auth` and `kx.rbac` are peers** with separate private namespaces; the host joins them with
  `.kx.auth.setPolicy .kx.rbac.policy[]` ([ADR 0007](docs/adr/0007-peer-auth-rbac-modules.md)). RBAC's
  only calls back are ``.kx.auth.authorize[`admin;`kx.rbac]`` and `.kx.auth.current[]`.
- **Declared authorization belongs to the seam.** `protect` and `loadAnnotations` delegate through the
  installed policy. aimeta is a soft dependency, loaded only by hosts that use annotations.
- **A host assigns the module to `.kx.auth`** (``.kx.auth:use`kx.auth``): a remote `.kx.auth.bind` resolves
  by name.
- **The CLI's command surface, `--json` envelope and exit codes are contracts** (`0` ok, `1` error, `2`
  usage, `3` auth-required, `4` denied), in [its README](packages/kx-auth-cli/README.md).

## Traps

1. **A rank-4 policy called with three arguments is a projection**, and `bind` then signals `'type`. The
   assert gates call the rank-agnostic `allows`, never the `policy` slot.
2. **Resource cover is segment-wise, never string prefix.** `` `data.trades `` must not cover
   `` `data.tradesecret ``; `like` would say it does. Pinned by `tests/rbac.q`.
3. **An activation verb must not capture its own wrapper** as the prior `.z` handler on a repeat call.
4. **q's own traps** bite dictionary storage, promotion, memoization, module-private qSQL, handler
   parameter names and persistence function names. Read [docs/q-gotchas.md](docs/q-gotchas.md) before
   changing any of them.

## Before committing

- `q tests/test.q` and `bash demos/local-assertion/run.sh`, from `public/`, both green. CLI touched? Its
  `pytest` too. Add or update a test for the behaviour you changed.
- A change to an `export` dict, the principal shape, the assert convention or the CLI's contracts updates
  its reference or README, and says "contract change" in the commit message.
- **Record every user-visible change in the CHANGELOG.** A commit that changes what `public/` does for a user
  adds a bullet under `[Unreleased]` in [`public/CHANGELOG.md`](CHANGELOG.md), in the same commit. Its
  sections are the GitHub Release notes. Internal refactors, tests and dev-only scaffolding need none. When
  the change has a GitHub issue, end the bullet `(#N)`.
- A structural or ways-of-working change updates this file.

## Security invariants

A change to one of these needs explicit review.

- **Default-deny everywhere.** `policy` starts as `{[p;a;r] 0b}`. An unset policy and an expired principal
  refuse. No fail-open setting.
- **Protected declarations fail closed.** A `protect` wrapper denies until `loadAnnotations[]` has
  associated it with aimeta's pair. A failed refresh keeps the prior snapshot. The wrapper always goes
  through `authorize`.
- **`bind` is gated by the policy it protects**: ``policy[loginPrincipal .z.u;`assert;`kx.identity]``. Who
  may assert is one grant, and another login on a shared kdb+ can't forge a `bind`.
- **`closeDecision` is the one fail-closed obligation rule.** An allow carrying an obligation the caller
  can't apply becomes a refusal there. Never re-implement it at a call site.
- **`assert` dominates every grant, administration included.** It belongs to a trusted intermediary, never
  to a tool acting for one principal.
- **The subject rule: the bound principal, else the caller's login**
  ([ADR 0005](docs/adr/0005-login-subject-fallback.md)). An unmapped login has empty groups. Operator
  hazard: an unbound handle decides as its login, so give an asserter control-plane grants only.
- **Login and asserted principals share one decision path.** `loginPrincipal` is built canonical, a fixed
  point of `promote`. Nothing downstream branches on provenance; `iss` (`` `kdb.local ``) is for audit.
  An anonymous login decides as a groupless nobody. Pinned by `tests/login-space.q`.
- **Administration follows the subject rule** ([ADR 0008](docs/adr/0008-current-principal-administration.md)).
  Only `bind` authorizes the connecting login itself. The admin gate is remote-only: a local `.z.w=0`
  call can already redefine the module, and is the bootstrap path.
- **A re-bind replaces the principal wholesale** (`tests/rebind.q`).
- **`check` is pure and takes an explicit principal**, unlike `entitled`, so a q process is a policy
  service over qIPC. Don't align them.
- **The memo never outlives a mutation.** A mutation bumps a version; the whole memo drops.
- **Policies read promoted fields, never raw `claims`**, a dict of char vectors, never symbols.
- **Activation is opt-in.** A bare `use` changes nothing. `activate*` verbs compose with any prior `.z`
  handler and are idempotent.

## q code

One flat private namespace per module, mutated with `::`. Sibling loads use `\l ::file.q`. Loading has no
side effects: `use` yields a dict. Blank comment lines are `/ .`. Comments state contracts, invariants and
non-obvious constraints; q detail goes in [docs/q-gotchas.md](docs/q-gotchas.md), rationale in an ADR.

## The `kx auth` CLI

q has no OAuth or JWT awareness, so the CLI handles tokens, and `kx auth assert --connect` binds the
result over qIPC.

- **It never imports `fastmcp`**: `kx-auth-core` and `httpx` only, PyKX lazily in the `[qipc]` extra.
- **`kx-auth-core` is a separate package.** Use its published wheel (`verify_token`, `exchange`, the
  claims projection); never vendor or reimplement it.
- **q owns promotion.** The projected principal is a payload, so `assert` without `--connect` is a preview.
  No promotion logic in Python.
- **One boundary, `kx_auth_cli/envelope.py`.** Commands return or raise a `CliError` subclass and run
  behind `guarded`, which owns the envelope, the exit code and "never a traceback".
- **The version comes from `cli-vX.Y.Z` tags** (`hatch-vcs`), matching the modules' release.

## Testing

Test first, in the layer that can see the behaviour. A change to the HTTP or perimeter half of `init.q`
also runs `bash demos/envoy-gateway/scripts/run.sh` (Docker); touching `assert` runs the CLI's `pytest` and
the demo. The suite's conventions, and what each suite can't reach: [tests/README.md](tests/README.md).
