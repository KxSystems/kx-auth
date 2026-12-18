# `kx.rbac` reference

The peer policy engine behind `kx.auth`'s decision seam: one table of three columns, with every grant
keyed on a group. Terms are defined in the [glossary](../../GLOSSARY.md), and
[Authorization for kdb+](../AUTHORIZATION.md) explains the model.

## Loading

```q
.kx.auth:use`kx.auth
.kx.rbac:use`kx.rbac
.kx.auth.setPolicy .kx.rbac.policy[]
```

Loading does nothing on its own. `kx.auth` refuses every request, including "may this caller assert an
identity", until a host installs a policy with `setPolicy`. kx.rbac needs kx.auth loaded as `.kx.auth`:
its administration gate calls `.kx.auth.authorize`, and its audit calls `.kx.auth.current`.

## Exports

| Export | Signature | Description |
|---|---|---|
| `grant` | `grant[group;action;resource]` | Add a grant idempotently. |
| `revoke` | `revoke[group;action;resource]` | Remove the exact grant row. |
| `setGrants` | `setGrants[table]` | Validate and replace the complete grant set. Doesn't persist. |
| `grants` | `grants[]` | The current `(grp;act;res)` table. |
| `effective` | `effective[principal]` | The grants held by the principal's `groups`. |
| `check` | `check[principal;action;resource]` | One decision, without connection state. |
| `explain` | `explain[principal;action;resource]` | The decision, the matching rows, or the first reason for refusal. |
| `verify` | `verify[]` | Policy findings as `(severity;issue;detail)`. |
| `report` | `report[fatal]` | Print the findings and, when `fatal` is true, signal on errors. |
| `configureStore` | `configureStore[path]` | Set the snapshot path. Local calls only. |
| `save` | `save[]` | Persist the grant table to the configured store. |
| `load` | `load[]` | Validate and replace the grant set from the configured store. |
| `policy` | `policy[]` | The decision function for `.kx.auth.setPolicy`. |
| `apply` | `apply[operations;dryRun]` | Apply an ordered `grant`/`revoke` batch as one persisted transition, or return its diff. |
| `replace` | `replace[table;dryRun]` | Persist and install a complete snapshot as one transition, or dry-run it. |

Principals passed directly to `effective`, `check` and `explain` must be canonical policy principals,
with a top-level symbol `groups`. `kx.auth` produces that shape for login and asserted identities alike.
A principal without one holds no groups, and matches no grant.

There is no `.kx.rbac.show`. `show` is a subcommand of the `kx rbac` CLI, and it fronts `grants[]`.

Every verb that changes the grants or the store first passes the
[administration gate](#administration). From a remote caller, those verbs can also signal
`.kx.auth.authorize`'s `denied: <sub> not permitted admin on kx.rbac`, which isn't repeated below.

## Exports in detail

### `grant[group;action;resource]`

- **`group`**: a non-null symbol.
- **`action`**: a symbol; null is the action wildcard.
- **`resource`**: a symbol, a dotted path with no empty segment; null is the resource wildcard.
- **Result**: the number of grant rows now held. A grant already held changes nothing.
- **Errors**: `kx.rbac.grant: group, action and resource must be symbol atoms`, `kx.rbac.grant: group
  must not be null`, and `kx.rbac.grant: malformed resource path: <path>`.

```q
q).kx.rbac.grant[`trader; `read; `data.trades]
1
```

### `revoke[group;action;resource]`

Removes the row that matches all three exactly. Revoking a grant that isn't held changes nothing.

- **Arguments**: as for `grant`.
- **Result**: the number of grant rows now held.
- **Errors**: `grant`'s three, as `kx.rbac.revoke: ...`, and the
  [vital-grant guard](#the-vital-grant-guard)'s `kx.rbac REFUSED: no group would be left able to
  <action>:<resource>. ...`, when the row is the last holder of a vital grant.

```q
q).kx.rbac.revoke[`trader; `read; `data.trades]
0
```

### `setGrants[table]`

Replaces the whole live set. It doesn't persist: use `replace` for that. A set without an
administration grant locks out remote administrators until a local call restores one.

- **`table`**: a table of exactly the symbol columns `grp`, `act` and `res`.
- **Result**: the number of grant rows now held.
- **Errors**: `kx.rbac: invalid grant table — <faults>`, where the faults are `expected a table with
  columns grp, act, res`, `missing column(s): ...`, `unexpected column(s): ...`, `column(s) must be
  symbol: ...`, `group must not be null`, `malformed resource path(s): ...` or `duplicate grant row(s):
  ...`; and the vital-grant guard's refusal.

```q
q).kx.rbac.setGrants ([] grp:`superUsers`trader; act:`assert`read; res:`kx.identity`data.trades)
2
```

### `grants[]`

- **Arguments**: none.
- **Result**: the current grant table, columns `grp`, `act` and `res`, in a form suitable for promoting
  live changes back into a reviewed baseline script.
- **Errors**: none.

```q
q).kx.rbac.grants[]
grp        act    res
-----------------------------
superUsers assert kx.identity
trader     read   data.trades
```

### `effective[principal]`

The CLI reaches it as `kx rbac show --principal`.

- **`principal`**: a canonical principal dictionary.
- **Result**: the grant rows held by any of the principal's groups.
- **Errors**: none.

```q
q).kx.rbac.effective `sub`groups!(`alice; enlist `trader)
grp    act  res
-----------------------
trader read data.trades
```

### `check[principal;action;resource]`

Takes its principal as an argument and touches no connection state, so a q process with the module
loaded is already a policy service.

- **`principal`**: a canonical principal dictionary.
- **`action`**, **`resource`**: symbols.
- **Result**: `1b` if a grant held by one of the principal's groups covers the request; else `0b`.
- **Errors**: none.

```q
q).kx.rbac.check[`sub`groups!(`alice; enlist `trader); `read; `data.trades]
1b
```

### `explain[principal;action;resource]`

- **Arguments**: as for `check`.
- **Result**: a dictionary of `allowed` (boolean), `pair` (the request as `"action:resource"`),
  `groups`, `matched` (the covering grant rows) and `reason` (a string). On an allow the reason names the
  granting rows. On a refusal it names the first stage at which nothing applied: no groups, no grants for
  those groups, no grant of that action, or no grant covering the resource, with the nearest grants of
  that action.
- **Errors**: none.

```q
q).kx.rbac.explain[`sub`groups!(`bob; enlist `viewer); `read; `data.trades]
allowed| 0b
pair   | "read:data.trades"
groups | ,`viewer
matched| +`grp`act`res!(`symbol$();`symbol$();`symbol$())
reason | "no grants at all for group(s) viewer"
```

### `verify[]`

The CLI reaches it as `kx rbac verify`. See [lint findings](#lint-findings).

- **Arguments**: none.
- **Result**: a table of findings with columns `severity` (symbol), `issue` and `detail` (strings).
  Empty when there is nothing to report.
- **Errors**: none.

```q
q).kx.rbac.verify[]
severity issue                                detail                         ..
-----------------------------------------------------------------------------..
warning  "no group can administer the policy" "no grant confers `admin on `kx..
```

### `report[fatal]`

Prints each finding, or `kx.rbac.verify: no issues.`, to standard output.

- **`fatal`**: a boolean. When true, an `error` finding signals.
- **Result**: the findings table, as `verify[]` returns it.
- **Errors**: `kx.rbac.verify: the policy is unusable — see the errors above`, when `fatal` is true and a
  finding has severity `error`.

```q
q).kx.rbac.report[1b]
kx.rbac.verify: no issues.
severity issue detail
---------------------
```

### `configureStore[path]`

Run from local startup code. Remote callers can't choose a filesystem path.

- **`path`**: a file symbol such as `` `:/etc/kx/grants ``, or a string.
- **Result**: the store path, as a file symbol.
- **Errors**: `kx.rbac.configureStore: local calls only`, `kx.rbac: expects a file path, e.g.
  `:/etc/kx/grants`, and `kx.rbac.configureStore: the store path is a directory, not a file: <path>`.

```q
q).kx.rbac.configureStore "/etc/kx/grants"
`:/etc/kx/grants
```

### `save[]`

Writes the grant table to a temporary file beside the store, then renames it into place.

- **Arguments**: none.
- **Result**: the store path.
- **Errors**: `kx.rbac: no policy store configured; call configureStore[path] locally at startup`, and
  `kx.rbac: the store path is a directory, not a file: <path>`, both before anything is written.

```q
q).kx.rbac.save[]
`:/etc/kx/grants
```

### `load[]`

Replaces the live set with the store's, rather than merging.

- **Arguments**: none.
- **Result**: the number of grant rows now held.
- **Errors**: the missing-store error as for `save`; `kx.rbac.load: no such file: <path>`;
  `kx.rbac.load: cannot read the file: <error>`; `setGrants`'s invalid-table error; and the vital-grant
  guard's refusal.

```q
q).kx.rbac.load[]
2
```

### `policy[]`

- **Arguments**: none.
- **Result**: a rank-4 function, `(principal;action;resources;ctx) -> `allowed`obligations`, for
  `.kx.auth.setPolicy`. It ignores `ctx` and never narrows any axis but `resources`. A `resources`
  obligation appears only when the permitted set is a strict subset of the request, so an unnarrowed
  allow carries no obligations.
- **Errors**: none.

```q
.kx.auth.setPolicy .kx.rbac.policy[]
```

### `apply[operations;dryRun]`

See [transactions](#transactions).

- **`operations`**: a table of the symbol columns `op`, `grp`, `act` and `res`, where `op` is `grant` or
  `revoke`, applied in order. Repeated operations are idempotent, so a batch can be retried.
- **`dryRun`**: a boolean atom. A dry run needs no admin grant and no store, and changes nothing.
- **Result**: a dictionary of `dryRun`, `changed`, `beforeCount`, `afterCount`, `added` and `removed`
  (grant tables), `findings` (as `verify[]`), `wouldPersist` (a store is configured) and `persisted`.
- **Errors**: `kx.rbac.apply: dryRun must be a boolean atom`; `kx.rbac: invalid operation table —
  <faults>`, where the faults include `unknown operation(s): ...` and the grant-row faults; the
  vital-grant guard's refusal; and, when committing, `save`'s errors.

```q
q)ops:([] op:enlist `grant; grp:enlist `trader; act:enlist `read; res:enlist `data.trades)
q).kx.rbac.apply[ops; 1b]`changed`added
1b
+`grp`act`res!(,`trader;,`read;,`data.trades)
```

### `replace[table;dryRun]`

The same transaction as `apply`, for a whole-policy replacement chosen explicitly.

- **`table`**: a grant table, as for `setGrants`.
- **`dryRun`**: a boolean atom.
- **Result**: as for `apply`.
- **Errors**: `kx.rbac.replace: dryRun must be a boolean atom`; `setGrants`'s invalid-table error; the
  vital-grant guard's refusal; and, when committing, `save`'s errors.

```q
q)t:([] grp:`superUsers`policyAdmins`trader; act:`assert`admin`read; res:`kx.identity`kx.rbac`data.trades)
q).kx.rbac.replace[t; 1b]`afterCount
3
```

## Matching

A null action or resource cell is a wildcard. Otherwise actions match exactly: `write` doesn't imply
`read`. Verb sets are small and closed, so an ordering concept would cost more than the handful of rows
it saves.

Grant tables contain exactly `grp`, `act` and `res`, all symbol columns. Groups must be non-null, and an
unexpected column is rejected rather than ignored.

Resources are dotted paths, and cover runs segment by segment, never as a string prefix:

| Grant | Request | Covered |
|---|---|---|
| `data.trades` | `data.trades.price` | yes, a descendant segment |
| `data.trades` | `data.tradesecret` | no, not a segment boundary |
| `data.trades` | `data` | no, cover never runs child to parent |
| null resource | anything | yes, the resource wildcard |
| null action | any action | yes, the action wildcard |

The model has no deny rows and no separate role entity. Resource taxonomy expresses exceptions, and IdP
groups are the roles.

Decisions are memoised on the `(groups;action)` pair. Every mutation bumps a version counter, and the
whole memo is dropped on a version change, since a stale allow is a security bug and grants change
rarely.

A decision costs the same however many grants a subject's groups make applicable, because cover is
decided by ancestor membership rather than a scan of each grant. A resource vector is answered in one
vectorised pass, since `policy[]` installs at rank 4, so there's no reason to loop over resources to keep
a batch small.

## Administration

Remote mutations and persistence require the principal in effect to hold `admin` on `kx.rbac`, through
`.kx.auth.authorize`, so a bound asserted principal and an unbound direct-login principal follow the same
policy. Only in-process calls, where `.z.w=0`, bypass it: the host's own startup script or console. A
qIPC connection from the same machine has a non-zero handle and is gated like any other client. The
bypass is safe because in-process code can call `.kx.auth.setPolicy` and replace the decision function
outright, and it is how the first grant gets made. Remote changes print an audit line naming the
effective principal and the connecting login.

### Transactions

`apply` validates every row, builds the complete candidate in order, applies the vital-grant guard to
that final candidate, lints it, then writes the snapshot before installing it in memory. `replace` does
the same for a whole table.

- Only the guard refuses. The lint runs on the same candidate, but its findings are only reported, so a
  transaction that lints badly still commits.
- The write is the commit point. A failed write leaves both the live policy and its memo generation
  untouched.
- A dry run returns whether the candidate changes anything, its added and removed rows, and its
  findings, without an admin grant or a configured store, and changes no state. The guard still
  applies, so a dry run of a lockout signals as the real one would.

Single-row `grant` and `revoke` suit reviewable startup scripts. Operator tooling should prefer `apply`
and `replace`, which persist by default and leave no live-but-unsaved window.

### The vital-grant guard

Two grants are guarded, because losing the last holder of either leaves the deployment unrecoverable:

| Grant | Losing it means |
|---|---|
| `assert` on `kx.identity` | no user session could be established |
| `admin` on `kx.rbac` | no remote caller could repair the policy |

The guard refuses only a transition that removes the last holder of a grant that currently has one.
Bootstrapping in any order is never blocked, and an already-broken policy can still be repaired. It
applies to local calls too. It runs in `revoke`, `setGrants`, `load`, `apply` and `replace`, and prints
the current holders before it signals.

### Lint findings

`verify[]` returns these, and `report[fatal]` prints them. All four are advisory, and none blocks a
transaction.

| Severity | Issue | Refused by the guard? |
|---|---|---|
| `error` | no group can assert an identity | only if a change removes the last holder |
| `warning` | no group can administer the policy | only if a change removes the last holder |
| `warning` | an asserter tier also holds non-control-plane grants | no |
| `note` | a total wildcard grant exists | no |

The guard asks whether a change would strand the deployment, and refuses it. `verify` asks whether the
resulting policy is sane, and tells you. So a set can fail `verify` with every update path having run
correctly: a host that builds its policy up from empty and never declares an asserter is never blocked,
a leaky asserter tier and a total wildcard are never refused, and a snapshot restored with `load` passes
validation and the guard without anyone checking that it lints clean.

## Persistence

The host calls `configureStore[path]` locally during bootstrap. An administrator then persists live
changes with `save[]` and restores the configured snapshot with `load[]`.

The path names a file. `configureStore` refuses a directory, and so does every write (`save`, and a
persisted `apply` or `replace`), in case a directory has appeared at the path since. A refused write
signals before anything is written and leaves the live grants and the policy version unchanged.

The store is the bare `(grp;act;res)` table, written with `set` and read with `get`. There's no
intermediate format, so nothing parses it, and any q process can query it without loading either module:

```q
q)select from get hsym `$"/etc/kx/grants" where act=`read
grp    act  res
-----------------------
trader read data.trades
```

Transaction metadata isn't stored beside it, and the derived path segments are recomputed on load rather
than trusted from the file.

A store path containing `-` can't be written as a bare symbol literal: `` `:/var/kx/rbac-grants `` parses
as `` `:/var/kx/rbac `` minus an undefined variable `grants`. Keep the path literal-safe, or build it with
`` hsym `$"..." ``. See [q-gotchas](../q-gotchas.md).
