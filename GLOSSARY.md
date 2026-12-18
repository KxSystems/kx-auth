# Glossary

The vocabulary of kx.auth and kx.rbac. [Authorization for kdb+](docs/AUTHORIZATION.md) explains how the
pieces fit, and the references for [kx.auth](docs/auth/reference.md) and
[kx.rbac](docs/rbac/reference.md) give the exact shapes.

**Principal.** A dictionary describing the subject: `sub`, `groups`, and optionally `client`, `iss`,
`tenant`, `aud`, `scopes`, `exp` and `claims`. Promotion refuses one whose fields don't have the
documented shape, so a policy never sees a malformed principal.

**Subject.** Who is asking. Always a promoted principal, never a raw token. A connection's subject is
the request principal if one is set, else the principal bound to its handle, else its own login.

**Principal in effect.** The subject the enforcing verbs (`require`, `authorize`, `entitled`, `scope`)
read. The inspecting verbs (`kx.auth.explain`, `kx.rbac.check`) are handed a principal instead.

**Promotion.** Canonicalising a principal into policy-facing fields: symbolising identifiers, widening
lists, resolving `groups` and `tenant` from claim paths, and turning `exp` into a q timestamp. One
implementation serves every transport, so qIPC and HTTP yield identical principals.

**Claims.** The raw identity payload, kept as char vectors for audit. Policies don't read it; they read
the promoted fields.

**Claim path.** A dotted path into `claims`, such as `"realm_access.roles"`, that promotion reads
`groups` or `tenant` from. Set with `setClaims`.

**Assert.** Putting a principal in effect on a connection, with `bind` over qIPC or the `x-kx-principal`
header over HTTP. It is itself gated by a grant: `assert` on `kx.identity`.

**Asserter.** A trusted intermediary, such as an MCP server, an application server or an OAuth proxy,
that connects as a service account and asserts the end user it is acting for. q trusts the assertion
because of the connection it arrived on and the grant the asserter's login holds.

**Service account.** The kdb+ login an asserter connects with. It authenticates the connection through
`.z.pw`; the end user never logs in.

**Login principal.** The principal a kdb+ login decides as when nothing is asserted: its `sub` is the
login, its groups come from `setLoginGroups`, and its `iss` is `kdb.local`. An unmapped login has no
groups, which match no grant.

**Policy.** The deployment's decision function, installed with `setPolicy`. At rank 3 it takes
`(principal;action;resource)` and answers a boolean; at rank 4 it takes
`(principal;action;resources;ctx)` and answers `allowed` and `obligations`. Until one is installed,
everything is refused.

**Seam.** The one place every decision goes through: kx.auth's verbs calling the installed policy.
kx.auth never looks inside the policy.

**Grant.** One kx.rbac row: a group, an action and a resource.

**Group.** What every grant is keyed on. It comes from the IdP, through the principal's `groups`, or from
a login through `setLoginGroups`. IdP groups are the roles; there is no separate role entity.

**Action.** What the caller wants to do, such as `read` or `exec`. Deployment-defined: the engine
validates its structure, not its vocabulary. Actions match exactly, so `write` doesn't imply `read`.

**Resource.** What the caller wants to do it to, as a dotted path such as `data.trades`. The resource
namespace isn't the table namespace.

**Cover.** Whether a grant's resource contains the requested one, matched segment by segment:
`data.trades` covers `data.trades.price` but not `data.tradesecret`.

**Wildcard.** A null action or resource in a grant, which matches any. Groups are never null.

**Control plane.** The module's own resources under the reserved `kx.*` root: `kx.identity` (may this
caller assert?), `kx.rbac` (may it administer the policy?) and `kx.q` (may it evaluate raw q at the
perimeter?). A host must not put its own resources there.

**Context.** What the caller declares about its request, as a dictionary of axes: the things a policy is
permitted to narrow. Optional; `(::)` declares none, and the decision is then a boolean.

**Axis.** One key of a context, such as `from` or `syms`, with an atom or simple vector as its value.
`resources` is always declared implicitly, because it is the argument.

**Obligation.** A narrowing of one declared axis: allow, but only this much. The permitted subset of
resources is one; a clipped time range is another. An absent axis means nothing was narrowed. An empty
obligation set is an unconditional allow, and an empty narrowing on an axis allows nothing.

**Capability check.** A decision about whether a caller may invoke something at all. It needs no
knowledge of data, so it can sit in a proxy, a container or the host. A data gate, which decides whether
this principal may touch this specific resource, can only run in the process holding the data.

**Declared authorization.** Enforcing the `@authorize action resource` an aimeta annotation publishes on
a function, through a `protect` wrapper and `loadAnnotations`. It passes no context, so it suits
capability-only decisions.

**Perimeter gate.** The opt-in `.z.pg`/`.z.ps` gate `activatePerimeter` installs. It requires `eval` on
`kx.q` for every remote qIPC message and never parses the q it gates.

**Perimeter trust.** The opt-in `setHttpTrustPerimeter[1b]`, which lets an HTTP proxy assert a principal
without the assert grant, on network position alone. Off by default, and audited on every use.

**Vital grant.** One of the two grants kx.rbac's guard won't let a change remove the last holder of:
`assert` on `kx.identity` and `admin` on `kx.rbac`. Losing either leaves the deployment unrecoverable
from outside the process.

**Lint finding.** A `(severity;issue;detail)` row from `verify[]`, such as a total wildcard or an
asserter tier that also holds data grants. Advisory: it never blocks a change.

**Policy store.** The file kx.rbac persists its grants to, configured locally with `configureStore`. It
holds the bare `(grp;act;res)` table, written with `set` and read with `get`.

**Transaction.** An `apply` or `replace`: a batch validated, guarded and linted as one candidate, then
written to the store before it is installed. A dry run reports the difference without changing anything.
