# `kx.auth` reference

Identity assertion and the default-deny Subject/Action/Resource seam. Terms are defined in the
[glossary](../../GLOSSARY.md), and [Authorization for kdb+](../AUTHORIZATION.md) explains the model and
walks through setting up a host.

## Loading

```q
.kx.auth:use`kx.auth
```

Assign the module to the global `.kx.auth`. A remote caller's `.kx.auth.bind` resolves by name, so this
is a requirement on hosts, not a convention. `use` on its own changes nothing: no `.z` handler is
installed until an `activate` verb is called, and every decision is refused until `setPolicy` installs a
policy.

## Exports

| Export | Signature | Description |
|---|---|---|
| `bind` | `bind[principal]` | After policy permits the caller's login to `assert` on `kx.identity`, promote the principal and bind it to the current handle (`.z.w`). |
| `current` | `current[]` | The principal in effect: the request principal, else the one bound to this handle, else the caller's own login. |
| `valid` | `valid[]` | `1b` if the principal in effect is unexpired. |
| `require` | `require[]` | Signals `'denied` when no valid principal is in effect, else returns it. |
| `authorize` | `authorize[action;resource]` | Require a valid principal and enforce the installed policy on one resource, with no context. |
| `entitled` | `entitled[action;resources]` | The subset of `resources` the valid principal may reach. |
| `setPolicy` | `setPolicy[fn]` | Install the decision function, at rank 3 or rank 4. |
| `protect` | `protect[lambda]` | An arity-preserving wrapper that enforces the lambda's loaded `@authorize` declaration. |
| `loadAnnotations` | `loadAnnotations[]` | Load aimeta's `@authorize` declarations as one atomic snapshot. Local calls only. |
| `configure` | `configure[(user;password)]` | Set the one service account `.z.pw` accepts. |
| `setClaims` | `setClaims[paths]` | Set the dotted claim paths that promote `groups` and `tenant`. |
| `setLoginGroups` | `setLoginGroups[map]` | Declare the groups a kdb+ login carries. |
| `setHttpTrustPerimeter` | `setHttpTrustPerimeter[b]` | Trust the HTTP principal header on network perimeter alone. Off by default. |
| `activate` | `activate[]` | Install `.z.pw`, `.z.po` and `.z.pc`. |
| `activateHttp` | `activateHttp[]` | Install `.z.ph`, `.z.pp`, and `.z.pm` when one is installed, for assertion behind a gateway. |
| `activatePerimeter` | `activatePerimeter[]` | Install the coarse `.z.pg`/`.z.ps` gate, requiring `eval` on `kx.q`. |
| `scope` | `scope[action;resources;ctx]` | The general decision verb: many resources, an optional declared context, and obligations out. |
| `explain` | `explain[principal;action;resources;ctx]` | The same decision for a principal passed explicitly, reported rather than raised. |

`promote`, `serveHttp`, `httpMayAssert` and `clear` are not exported and can't be reached through `use`.
They are described below as behaviour, not API.

Any verb that runs a decision also signals when the installed policy answers malformed, because that is
a host bug and not a refusal. Those errors are listed once, under
[a malformed policy answer](#a-malformed-policy-answer), and not repeated for each export.

## Exports in detail

### `bind[principal]`

Puts a principal in effect on the calling handle, for every later request on it.

- **`principal`**: a dictionary with symbol keys. It is promoted first; [the principal](#the-principal)
  lists the shape promotion accepts.
- **Result**: nothing (`::`).
- **Errors**:
  - `denied: caller <login> not permitted to assert identity (grant `assert on `kx.identity, and map the
    login with setLoginGroups)`, when the connecting login's own principal may not `assert` on
    `kx.identity`. An allow that comes with an obligation counts as a refusal here, since `bind` can't
    apply one.
  - `kx.auth: malformed principal: <field> must be <what>, got <type>`, when promotion refuses it. One
    field is named per refusal, never its value. A non-dictionary, a keyed table, non-symbol keys and
    duplicate keys are refused the same way.

A refused bind leaves the handle as it was; see
[a refused bind changes nothing](#a-refused-bind-changes-nothing).

```q
h:hopen `$":localhost:5011:svcuser:pw"
h(`.kx.auth.bind; `sub`groups!(`alice; enlist `trader))
```

### `current[]`

- **Arguments**: none.
- **Result**: the principal in effect, a dictionary, by [the subject rule](#the-subject-rule). A
  login-derived principal is `` `sub`groups`iss!(login; groups; `kdb.local) ``.
- **Errors**: none.

```q
q).kx.auth.current[]`sub
`alice
```

### `valid[]`

- **Arguments**: none.
- **Result**: `1b` if the principal in effect has no `exp`, or an `exp` later than `.z.p`; else `0b`.
- **Errors**: none.

```q
q).kx.auth.valid[]
1b
```

### `require[]`

For a function that needs a valid identity but has no distinct action or resource.

- **Arguments**: none.
- **Result**: the principal in effect.
- **Errors**: `denied: no valid principal in effect on this handle (expired)`.

```q
principalSummary:{[] `sub`groups#.kx.auth.require[]}
```

### `authorize[action;resource]`

Calls `require[]`, asks the installed policy, and returns the principal, so there is no need to call
`require[]` first. It declares no context, so an obligation the policy hands back can't be applied and
is a refusal.

- **`action`**: a symbol, the deployment's verb.
- **`resource`**: a symbol, a dotted path. The resource namespace isn't the table namespace: the q table
  `trades` might be the resource `data.trades`.
- **Result**: the principal in effect.
- **Errors**:
  - `require[]`'s error.
  - `denied: <sub> not permitted <action> on <resource>`, followed by the policy's reason when it gave
    one. While no policy is installed, the text ends with a note saying so.
  - The reason `allowed only subject to obligation(s) on <axes>, which this call cannot apply; use
    scope[action;resources;ctx] to receive and apply a narrowing`, when the policy narrowed.
  - `kx.auth: resources must be symbols, got type <type>`.

```q
getTrades:{[s]
  .kx.auth.authorize[`read; `data.trades];
  select from trades where sym=s }
```

### `entitled[action;resources]`

`scope` with no context, answering the `resources` narrowing as a list.

- **`action`**: a symbol.
- **`resources`**: a symbol vector, or one symbol.
- **Result**: the symbol vector of permitted resources. A refused request answers an empty vector, and an
  empty `resources` answers itself, rather than signalling.
- **Errors**: `require[]`'s error, and `kx.auth: resources must be symbols, got type <type>`. A policy that
  signals isn't a refusal: its error propagates, so a broken policy fails closed and loudly.

```q
q).kx.auth.entitled[`read; `data.trades`data.quotes]
,`data.trades
```

### `setPolicy[fn]`

Replaces the default, which denies everything. The rank is read once, here.

- **`fn`**: a function of rank 3, `(principal;action;resource) -> boolean`, or rank 4,
  `(principal;action;resources;ctx) -> dict` with `allowed` (a boolean atom) and `obligations` (a
  dictionary), and optionally `reason` (a string). A projection counts its unfilled arguments. A
  composition or primitive, whose rank can't be read, is taken as rank 3.
- **Result**: `fn`.
- **Errors**:
  - `kx.auth.setPolicy: expects a function — (principal;action;resource) -> boolean, or
    (principal;action;resources;ctx) -> `allowed`obligations!(boolean;dict)`.
  - `kx.auth.setPolicy: a policy takes 3 arguments (principal;action;resource) or 4
    (principal;action;resources;ctx), not <n>`.

```q
.kx.auth.setPolicy .kx.rbac.policy[]
```

### `protect[lambda]`

Wraps a published function so that each call asks the policy its declared `action resource` pair. The
wrapper denies until `loadAnnotations[]` has loaded that declaration. See
[declared authorization](#declared-authorization).

- **`lambda`**: a q lambda of 0 to 7 arguments.
- **Result**: a wrapper of the same arity, a `104h` projection.
- **Errors**: `kx.auth.protect: local calls only`, `kx.auth.protect: expects a q lambda`, and
  `kx.auth.protect: supports functions with at most 7 arguments`. A call to the wrapper signals
  `denied: protected function has no loaded @authorize requirement; call .kx.auth.loadAnnotations[]`
  before a load, and `authorize`'s errors after one.

```q
/ @authorize read data.trades
getTrades:.kx.auth.protect {[s] select from trades where sym=s }
```

### `loadAnnotations[]`

Reads aimeta's function model and associates each protected wrapper with its `@authorize` pair. A failed
load keeps the previous snapshot; a successful one replaces it whole.

- **Arguments**: none.
- **Result**: the number of declarations loaded.
- **Errors**, each prefixed `kx.auth.loadAnnotations: `:
  - `local calls only`;
  - `aimeta is unavailable; load and initialize kx.aimeta first`;
  - `cannot read aimeta functions: <error>`, and `aimeta returned a malformed function collection`;
  - `aimeta function collection has no name column`;
  - `protected published function(s) have no @authorize declaration: <names>`;
  - for one declaration: `function name must be a symbol atom`, `malformed @authorize metadata for
    <name>`, `action and resource must be strings for <name>`, `action must not be empty for <name>`,
    `malformed resource path for <name>`, `cannot resolve <name>`, and `<name> is annotated but is not a
    .kx.auth.protect wrapper`;
  - `duplicate annotated function name`, and `two annotations resolve to one protected function`.

```q
q).kx.auth.loadAnnotations[]
1
```

### `configure[(user;password)]`

A self-contained development and reference verifier. Once set, `.z.pw` accepts this account and no
other: it replaces the prior `.z.pw` rather than composing with it, so a login the prior verifier would
have accepted is refused. Leave it unset to keep the prior verifier, such as a `-U` password file.

- **`(user;password)`**: a two-item list, the login as a symbol and the password as a string.
- **Result**: the pair.
- **Errors**: `kx.auth.configure: expects (`user;"password")`, for anything that doesn't have two items.

```q
.kx.auth.configure (`svcuser; "service-account-pw")
```

### `setClaims[paths]`

Merges over the defaults `` `groups`tenant!("";"tenant") ``. See [claim paths](#claim-paths).

- **`paths`**: a dictionary from promoted field to a dotted path into `claims`. A path is a string; a
  symbol is stored as its string.
- **Result**: the claim paths now in force.
- **Errors**: `kx.auth.setClaims: expects a dict, e.g. ...`, and `kx.auth.setClaims: the path for
  <field> must be a string or a symbol, got type <n>`. A refused call changes no path.

```q
q).kx.auth.setClaims `groups`tenant!("realm_access.roles";"org.tenant")
groups| "realm_access.roles"
tenant| "org.tenant"
```

### `setLoginGroups[map]`

A kdb+ login carries no IdP groups, so this declares them. Partial updates merge, and an unmapped login
has no groups, which matches no grant.

- **`map`**: a dictionary from login symbol to a group symbol or symbol vector.
- **Result**: the whole login map now in force.
- **Errors**, each prefixed `kx.auth.setLoginGroups: `: `expects a dict, e.g. ...`, `keys must be login
  symbols`, `login keys must not be null`, and `values must be a symbol or a symbol vector`.

```q
q).kx.auth.setLoginGroups (enlist `svcuser)!enlist `superUsers
svcuser| superUsers
```

### `setHttpTrustPerimeter[b]`

For a deployment that can't yet map its proxy's login. It is consulted only after the assert grant has
refused, and prints an audit line when turned on and on every use. See
[behind an HTTP gateway](#behind-an-http-gateway).

- **`b`**: a boolean atom.
- **Result**: `b`.
- **Errors**: `kx.auth.setHttpTrustPerimeter: expects a boolean`.

```q
q).kx.auth.setHttpTrustPerimeter 0b
0b
```

### `activate[]`

Installs the service-account password check and the handle lifecycle callbacks, composing with the
handlers already there. No authorization happens here.

- **Arguments**: none.
- **Result**: nothing on the first call; `1b` on a repeated call, which changes nothing.
- **Errors**: none.

```q
.kx.auth.activate[]
```

### `activateHttp[]`

Reads the principal from the `x-kx-principal` header on every HTTP request. Call it after every HTTP
handler is in place.

- **Arguments**: none.
- **Result**: nothing on the first call; `1b` on a repeated call.
- **Errors**: none at install. Per request, see [behind an HTTP gateway](#behind-an-http-gateway).

```q
.kx.auth.activateHttp[]
```

### `activatePerimeter[]`

Gates every remote qIPC message, `bind` included, on `eval` for `kx.q`, then passes it unchanged to the
prior handler. It never parses the q it gates.

- **Arguments**: none.
- **Result**: nothing on the first call; `1b` on a repeated call.
- **Errors**: none at install. A gated message gets `authorize`'s errors.

```q
.kx.auth.activatePerimeter[]
```

### `scope[action;resources;ctx]`

Enforces, and returns the obligations the caller must apply. See [obligations](#obligations).

- **`action`**: a symbol.
- **`resources`**: a symbol vector, or one symbol.
- **`ctx`**: a dictionary of declared axes, or `(::)` for none. Each value is an atom or a simple
  vector, or empty. Either empty dictionary means none.
- **Result**: the obligations, a dictionary from axis to narrowing. An empty dictionary is an
  unconditional allow.
- **Errors**:
  - `require[]`'s error.
  - `denied: <sub> not permitted <action> on <resources>`, with the policy's reason when it gave one. A
    long resource list is cut short to keep the text under q's 254-byte limit on a signal.
  - `kx.auth.scope: ` followed by the context's fault: `a context must be a dictionary`, `a context keys
    must be symbols`, `a context has duplicate keys`, `` `resources is reserved — it is always declared,
    so pass it as the resources argument ``, `context key(s) <keys> are reserved: `kx and `kx.* belong to
    the module`, or `context axis <keys> must be an atom or a simple vector, got type <types>`.
  - `kx.auth: resources must be symbols, got type <type>`.

```q
/ the narrowing if there is one, else what was asked for: test membership, never a null or a fill
narrowed:{[o;k;v] $[k in key o; o k; v]}

o:.kx.auth.scope[`read; `data.trades; `syms`from`to!(syms; from; to)]
select from trades
  where sym in narrowed[o; `syms; syms],
        time within (narrowed[o; `from; from]; narrowed[o; `to; to])
```

### `explain[principal;action;resources;ctx]`

The decision `scope` would make, reported rather than raised. It takes the principal explicitly, like
`kx.rbac.check`: enforcement reads the principal in effect, and inspection is handed one. A
caller-supplied subject on an enforcing verb would let any caller name any principal.

- **`principal`**: a canonical principal dictionary.
- **`action`**, **`resources`**, **`ctx`**: as for `scope`.
- **Result**: a dictionary of `allowed` (boolean), `obligations` (dictionary), `reason` (string) and
  `denial` (the text `scope` would signal, or `""`). The denial text is never shortened.
- **Errors**: never a refusal. `kx.auth.explain: ` followed by a context fault as for `scope`, and
  `kx.auth: resources must be symbols, got type <type>`.

```q
q).kx.auth.explain[`sub`groups!(`bob; enlist `viewer); `read; `data.trades; ::]
allowed    | 0b
obligations| (,`resources)!,`symbol$()
reason     | ""
denial     | "denied: bob not permitted read on data.trades"
```

## The principal

A dictionary describing the subject. The module reads `exp` for validity, promotes configured claims into
policy-facing fields, and checks permissions through the installed policy.

Promotion is the one canonicalisation authority: qIPC's `bind` and the HTTP path both go through it, so
the two transports yield identical principals. It adds `groups`, symbolises `sub`, `client` and `iss`,
widens `aud` and `scopes` to symbol vectors, resolves `tenant`, and turns a unix-seconds `exp` into a q
timestamp so it compares directly with `.z.p`. What it can coerce, it does. What it can't, it refuses:
`bind` signals `kx.auth: malformed principal: <field> must be <what>, got <type>`, and the HTTP path
answers `400` with the same text.

| Field | After promotion | Notes |
|---|---|---|
| `sub` | non-null symbol atom | from `claims.sub`, else `client`, when absent; a principal with no identity doesn't bind |
| `client`, `iss`, `tenant` | symbol atom, null allowed | when present |
| `groups` | symbol vector, empty allowed | always present; from the configured claim path when not given |
| `aud`, `scopes` | symbol vector, empty allowed | when present |
| `exp` | numeric atom of unix seconds, or a q timestamp | made a timestamp; a too-narrow short is left as it is and denies; a byte, string, list or boolean is refused |
| `claims` | dictionary | when present; never symbolised |
| anything else | untouched | `act` and unknown keys pass through |

Policies read promoted fields, never raw `claims`. `claims` stays as char vectors, an audit and
escape-hatch payload, so high-cardinality values like `jti` are never interned.

When the caller binds through PyKX, string claim values arrive as q symbols, so compare them as symbols
rather than applying `` `$ ``.

### Claim paths

`setClaims` takes a dictionary from promoted field to a dotted path into `claims`, merged over the
defaults `` `groups`tenant!("";"tenant") ``. An empty `groups` path means: search `groups`, then
`realm_access.roles`, then `roles`.

A path is a string. A symbol such as `` `realm_access.roles `` is accepted and stored as its string. Any
other value is refused by name, and a refused call changes no path.

## The subject rule

A connection's subject is the request principal if one is set, else the principal bound to the handle,
else the caller's own login.

A login-derived principal has exactly the shape promotion produces, so `promote` on it changes nothing,
and it carries `` iss:`kdb.local `` so provenance stays readable for audit. Nothing downstream branches
on how a principal arrived. An anonymous login (a client that sent no credentials, so `.z.u` is null)
decides as a principal with no groups rather than being refused as malformed.

The fallback is never elevated. It is only ever the caller's own login, and an unmapped login has empty
groups, which match no grant. A plain kdb+ with `-U` and no login map is default-deny.

> **Operator hazard.** An unbound handle decides as its connecting login, so keep a trusted asserter's
> tier to control-plane grants. Grant it `assert` and nothing else and the fallback is inert. Grant the
> same tier data access and an unbound handle reaches the data.

### A refused bind changes nothing

`bind` checks the assert gate and promotes the principal before it touches the handle. If either
refuses, `bind` signals and the handle keeps what it had: the previously bound principal, or none, in
which case requests decide as the connecting login. A refused re-bind does not clear the earlier
principal.

So a caller that re-binds a handle for a new user must treat a bind error as fatal for that request. If
it catches the error and sends the request anyway, the request runs as the previous user. Use one handle
per principal, or close the handle when a bind fails.

## Reserved names

Resource paths are dotted, and `kx.*` is reserved for the module's own control plane:

| Resource | Purpose |
|---|---|
| `kx.identity` | the assert target: may this caller assert an identity? |
| `kx.rbac` | the policy-administration target |
| `kx.q` | raw q evaluation at the perimeter |

A host must not put its own resources under that root. A host table named `identity` or `rbac` would
otherwise collide with a control-plane resource, and a data grant would confer a control-plane
capability. q sets the precedent by reserving `.z` and `.Q`. The reservation is convention, not
enforcement: the engine treats `kx.*` as an ordinary dotted path.

Context keys under `kx` are reserved too: `` `kx `` and `` `kx.* `` belong to the module, and `scope`
refuses them. A host key that only starts with the letters, such as `kxTrace`, is fine.

Bare q symbol literals admit letters, digits, `.` and `_`, but not `-`. Resources and verbs are yours to
name and stay literal-safe. Group names are your IdP's and may need `` `$"emea-desk-3" `` in a host
script. See [q-gotchas](../q-gotchas.md).

## Obligations

An obligation is a narrowing of one axis: allow, but only this much. An absent axis means nothing was
narrowed. An empty obligation set is an unconditional allow, and an empty narrowing on an axis is an
allow that yields nothing, never "no constraint". The model, and a worked context-aware policy, are in
[Authorization for kdb+](../AUTHORIZATION.md#writing-a-context-aware-policy).

**A policy may only narrow an axis the caller declared.** To constrain anything else it must refuse.
`resources` is always declared implicitly, because it is the argument, so a policy may always narrow it,
and the obligation is the permitted subset; `entitled` returns exactly that. Narrowing `resources` to
nothing is a refusal, not an allow. `authorize`, `bind` and the other gates declare no context, so any
obligation they are handed is a refusal. Declaring more context can only unlock a narrowing that would
otherwise have been a refusal.

The seam checks these, and refuses a policy's answer that fails one:

| Checked | Why |
|---|---|
| the obligation's axis was declared | else the caller couldn't apply it |
| the obligation's q type matches the declared value's exactly | `2026.08.20D09:00:00 > 900000000000` is `1b`, since q reads the long as nanoseconds since 2000, so a duration returned for a timestamp axis would silently pass every row |
| a list axis was narrowed, not widened | the return value is authoritative, so a superset would be obeyed |
| a declared axis value is an atom or a simple vector | a general list, string, table or dict can't be compared element by element. Refused where the caller declares it; an empty value declares nothing and is accepted |
| `resources` is a symbol vector | a string is a list of characters, and a mixed list lets a policy hand back a resource it was never asked about. Refused for `authorize`, `entitled` and `scope` |

It doesn't check that an ordered atom moved the safe way, which isn't decidable without knowing what the
axis means.

Test for an axis with `k in key o`, never with `^` or a null test: a missing key on a dictionary of
uniformly typed values returns a typed null, and `0Np ^ syms` signals `'type`. To grow an obligation
dictionary inside a policy, write `` o:o,(enlist `k)!enlist v ``; `o,:` and `` o[`k]: `` signal `'type`
once a second axis has a different type. See [q-gotchas](../q-gotchas.md).

### A malformed policy answer

These signal from every decision verb and from the assert gates:

- `kx.auth: the installed policy answered type <type> where a boolean was expected`, from a rank-3 policy
  that answers anything but a boolean (`0n`, `1`, a string). Before 0.5.2 such an answer was read as an
  allow.
- `kx.auth: the installed policy answered type <type> where a decision dictionary was expected`,
  `kx.auth: the installed policy's decision needs both `allowed and `obligations`, and `kx.auth: the
  installed policy's `allowed must be a boolean atom`, from a rank-4 policy.
- `kx.auth: an obligation set must be a dictionary`, and the other dictionary faults, for malformed
  obligations.
- `kx.auth: the installed policy narrowed undeclared axis/axes <axes> ...`, `kx.auth: obligation type
  mismatch on <axes> ...`, and `kx.auth: the installed policy widened <axes> beyond what the caller
  declared`.

## Declared authorization

For a stable grant on a published function, `kx.auth` enforces aimeta's `@authorize` metadata. `protect`
wraps the lambda, and `loadAnnotations[]` associates the wrapper's token with the declared pair.

- Lambdas only, of 0 to 7 arguments. The wrapper is a `104h` projection, which uses one of q's eight
  parameter slots.
- Wrappers fail closed: a protected function denies until `loadAnnotations[]` has succeeded.
- Declarations are keyed by token, not by function body, so byte-identical bodies keep distinct
  declarations.
- It goes through the installed policy, so it works with any policy.
- aimeta is a soft dependency. Hosts that only use explicit checks never load it.

**Declared authorization is capability-only.** `@authorize` carries literal values and the wrapper passes
only the function's own arguments, so the policy is always called with `ctx` as the empty dictionary
`` (`symbol$())!() ``, never `(::)`. A policy tests for an axis with `` `from in key ctx ``; `(::)~ctx` is
always false there. Don't protect a function whose data a policy narrows by context, such as an
entitlement window or a symbol or tenant restriction: call `scope` there and apply what it returns. If
such a function is protected anyway, a policy that refuses when an axis it would narrow is undeclared
makes it fail closed. A policy that allows when the axis is missing is obeyed as written, and the
function returns unnarrowed rows.

Explicit checks remain the right form for private functions and computed resources.

## The activation families

There are three independent, idempotent families. Each captures the prior handler at first activation
and composes with it rather than replacing it. The one exception is `.z.pw` once `configure` has set a
service account: then only that account logs in, and the prior verifier isn't called.

| Verb | Handlers | Gates |
|---|---|---|
| `activate` | `.z.pw`, `.z.po`, `.z.pc` | the service-account password check and the handle lifecycle; no authorization |
| `activateHttp` | `.z.ph`, `.z.pp`, `.z.pm` | per-request principal assertion from the `x-kx-principal` header, on every HTTP method |
| `activatePerimeter` | `.z.pg`, `.z.ps` | every remote qIPC message, on `eval` for `kx.q` |

`protect` is a fourth family, a per-function wrapper rather than a `.z` handler.

The perimeter gate is coarse enough to gate `bind` itself, so on an armed process an asserter also needs
`eval` on `kx.q`.

## Behind an HTTP gateway

`activateHttp[]` reads the principal from the case-insensitive `x-kx-principal` header, as JSON, promotes
it, and scopes it to the request. It is cleared on the way out, and on the error path.

It covers every method. `.z.pm`, which q calls for PUT, DELETE and every method other than GET and POST,
is wrapped only when a handler is already installed there, as `kx.rest` does with `autoBind`. With none,
q keeps answering those methods with 501. A handler installed after `activateHttp[]` replaces the wrapper,
and its requests run as the proxy's own login.

Two refusals happen before any principal takes effect. Each is answered `403`, with a JSON body naming
the reason, rather than signalled:

1. **Duplicate headers are refused**, even when the proxy holds the grant. Two headers show the proxy
   appended rather than replaced, and q won't resolve that by first match and bind the client's forged
   value.
2. **The proxy must hold the assert grant**, resolved through the same login map, asking the same policy
   question `bind` asks over qIPC.

A header that isn't valid JSON, or a principal promotion refuses, is answered `400`.

`setHttpTrustPerimeter[1b]` lets a deployment that can't yet map the proxy's login proceed anyway. It is
off by default, consulted only after the grant, and audited on every use. Prefer the grant, because it
can be checked.

Two controls q can't enforce, which the deployment must supply: q's HTTP port is unreachable except from
the proxy, and the proxy strips and then sets the principal header. Miss the strip and a client simply
sends it, the same class of defect as trusting a client-supplied `X-Forwarded-For`.
