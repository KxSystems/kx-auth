# `kx.rbac`: RBAC policy for q

`kx.rbac` is the peer policy engine behind [`kx.auth`](../auth/README.md)'s default-deny seam. It keeps
group-keyed grants in one `(grp;act;res)` table and hands its decision function to `.kx.auth.setPolicy`
through `policy[]`. It needs kx.auth loaded beside it, and its conda package, `q-kx-rbac`, brings
`q-kx-auth`.

Loading it does nothing on its own. `kx.auth` refuses every request, including "may this caller assert
an identity", until a host installs a policy.

## Documentation

- [Install guide](../../../docs/install.md)
- [`kx.rbac` reference](../../../docs/rbac/reference.md): the fifteen exports, segment-wise cover and
  wildcards, the `apply` and `replace` transactions, administration and persistence
- [Authorization for kdb+](../../../docs/AUTHORIZATION.md): the model, why there is no role entity, and
  how the two modules fit together

In an installed copy these links don't resolve; the docs are in the
[KxSystems/kx-auth](https://github.com/KxSystems/kx-auth) repository.

## License

Apache-2.0. See [LICENSE](LICENSE), a copy of the repository's, so the module carries its own terms
when it is copied onto the module path.
