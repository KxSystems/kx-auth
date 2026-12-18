# Identity and authorization for KDB-X

`kx.auth` and `kx.rbac` are peer q modules that let a kdb+ process act on behalf of an end user whose
identity was authenticated upstream, by a trusted gateway, proxy or application, without that user
logging in to kdb+. `kx.auth` carries the identity and provides a default-deny authorization seam.
`kx.rbac` is the policy engine that fills it, with group-keyed grants in one table. `kx auth` is the
optional CLI that does the OAuth work q deliberately won't.

New here? [Authorization for kdb+](docs/AUTHORIZATION.md) is the place to start. It covers the problem
these modules solve, the policy contract, where authorization is enforced and where it deliberately
isn't, and the supported deployment topologies.

## Why

- **Two identities, kept apart.** The connecting process authenticates the connection with a
  service-account login. The end user is asserted on that connection afterwards and never logs in, so
  `.z.pw` only ever sees the service account.
- **A default-deny Subject/Action/Resource seam.** `authorize[action;resource]` and
  `entitled[action;resources]` are the decision verbs. Until a deployment installs a policy, every
  question answers no, including "may this caller assert an identity at all".
- **An RBAC engine behind that seam, so you don't write the policy function.** `kx.rbac` is one table of
  `(group; action; resource)` grants with segment-wise cover, wildcards, no verb subsumption and no deny
  rules, plus verbs to declare, inspect, verify, explain and persist it. A single decision costs about
  3 µs. The policy persists as native kdb data, so any q process can read the grant table and query it.
- **One promotion path for both transports.** qIPC and HTTP go through a single canonicaliser, so a
  policy reads the same principal however the identity arrived, and a principal that can't be
  canonicalised is refused before a policy sees it.
- **No mandatory runtime dependencies.** Pure q, no shared objects, no network calls. Declared
  enforcement through metadata adds a soft aimeta dependency for hosts that opt into it.
- **An OAuth-aware client for the part q refuses to do.** The [`kx auth` CLI](packages/kx-auth-cli/)
  handles token acquisition, RFC 8693 exchange and the claims projection, and administers policy over
  either transport. See [choosing a path](docs/KX_AUTH_CLI.md#choosing-a-path).

## Quickstart

```q
/ host.q
.kx.auth:use`kx.auth;                                 / assign to the global so a remote .kx.auth.bind resolves
.kx.rbac:use`kx.rbac;
.kx.auth.activate[];                                  / wire .z.pw / .z.po / .z.pc, composing with any priors

.kx.auth.setLoginGroups[(enlist `svcuser)!enlist `superUsers];   / what groups that login carries

.kx.rbac.grant[`superUsers; `assert; `kx.identity];   / who may assert an identity
.kx.rbac.grant[`trader;     `read;   `data.trades];   / and who may read what
.kx.auth.setPolicy .kx.rbac.policy[];                 / install the peer engine explicitly

getTrades:{[s]
  .kx.auth.authorize[`read;`data.trades];             / 'denied unless the bound principal may read trades
  select from trades where sym=s };
```

The trusted caller then connects as the service account and asserts a user:

```q
h:hopen `$":localhost:5011:svcuser:pw";
h(`.kx.auth.bind; `sub`groups!(`alice; enlist `trader));   / refused unless the caller may assert
h(`getTrades;`AAPL);
```

Run the whole thing, with checks, in one command:

```bash
bash demos/local-assertion/run.sh
```

With a real identity in the picture, the `kx auth` CLI replaces the hand-built principal above. It
performs the same `bind` handshake, and reports back what q promoted the principal to:

```bash
# a platform-issued workload token, exchanged and asserted, with no browser and no server in between
export KX_AUTH_TOKEN="$(kubectl create token ingest-sa \
  | kx auth exchange --audience kdbx --token-url https://idp/token --json | jq -r .result.access_token)"

kx auth assert --connect localhost:5011 --user svcuser \
  --probe ".kx.auth.authorize[\`read;\`data.trades]" --json
```

## Documentation

| Doc | For |
|---|---|
| [Authorization for kdb+](docs/AUTHORIZATION.md) | the approach: the problem, the policy contract, the enforcement boundary, topologies, and setting up a host. Start here |
| [Install guide](docs/install.md) | installing with qmamba or pixi, the zip as the fallback, a clone for development, and checking it works |
| [kx.auth reference](docs/auth/reference.md) | the eighteen exports, the principal shape, the subject rule, obligations, declared authorization and the activation families |
| [kx.rbac reference](docs/rbac/reference.md) | the fifteen exports, cover and wildcards, the `apply` and `replace` transactions, administration and persistence |
| [GLOSSARY.md](GLOSSARY.md) | principal, assertion, grant, cover, obligation, context and the other terms the docs use |
| [`kx auth` CLI](docs/KX_AUTH_CLI.md) | token acquisition, exchange and assertion, and atomic `kx rbac` policy administration; [its package README](packages/kx-auth-cli/README.md) covers installing it |
| [demos/local-assertion/](demos/local-assertion/) | the runnable walkthrough: identity assertion plus four RBAC sets enforced by one engine, and a grant taking effect live with no reload |
| [demos/envoy-gateway/](demos/envoy-gateway/) | the same engine reached over HTTP through a real OAuth proxy (Keycloak, Envoy and KDB-X in Docker), the topology for interactive human access |
| [skills/](skills/) | agent guidance for [authoring grants](skills/kx-auth-policy/) and for [the CLI](skills/kx-auth-cli/) |
| [docs/decisions.md](docs/decisions.md) | the architecture decisions, and [q-gotchas](docs/q-gotchas.md) for the q implementation constraints |
| [CONTRIBUTING.md](CONTRIBUTING.md) | working on the modules, and [tests/README.md](tests/README.md) for the suite |
| [CHANGELOG.md](CHANGELOG.md) | what each release changed |

## Install

kx.auth and kx.rbac are the conda packages `q-kx-auth` and `q-kx-rbac` on the `kx` channel: install
`q-kx-rbac`, which brings `q-kx-auth`, with [qmamba](https://github.com/KxSystems/qmamba) or
[pixi](https://pixi.sh). The [install guide](docs/install.md) has both, and the release zip as the
fallback.

## Status

Pre-1.0. Everything described here is built and tested, and none of it is frozen yet.

A handful of surfaces are treated as public contracts: the two modules' exports, the principal shape a
policy reads, the `(grp;act;res)` grant schema, the store file format, and the CLI's commands, JSON
envelope and exit codes. Before 1.0 those can still change.

Built and covered by tests: identity assertion over qIPC and behind an HTTP gateway, the default-deny
seam, the `kx.rbac` engine with atomic transactions and persistence, declared authorization through
aimeta annotations, the opt-in perimeter gate, the `kx rbac` CLI over both transports, and a runnable
Keycloak plus Envoy topology.

## Related

- [KxSystems/aimeta](https://github.com/KxSystems/aimeta): the metadata model whose `@authorize`
  annotation publishes the permission a function needs.

## License

[Apache-2.0](LICENSE).
