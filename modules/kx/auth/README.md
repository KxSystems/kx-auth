# `kx.auth`: identity assertion for kdb+

A KDB-X module that lets a kdb+ process act on behalf of an end user whose identity was authenticated
upstream, by a trusted gateway, proxy or application, without that user logging in to kdb+ at all.

The connecting process authenticates the connection with a service-account login through `.z.pw`. The
end user is asserted on that connection afterwards and never logs in. kdb+ parses no tokens and does no
crypto: it trusts the assertion because of the connection it arrived on, and because the asserting login
holds a grant saying it may assert.

`scope[action;resources;ctx]` is the decision verb, and `authorize` and `entitled` are its shortcuts for
the two common cases. Until `setPolicy` installs the deployment's decision function, everything is
refused, including "may this caller assert an identity". `kx.auth` holds no policy of its own:
[`kx.rbac`](../rbac/README.md) is the peer engine that supplies one, and a host may install any other
function of the same shape.

## Documentation

- [Install guide](../../../docs/install.md)
- [`kx.auth` reference](../../../docs/auth/reference.md): the eighteen exports, the principal shape, the
  subject rule, obligations, declared authorization and the activation families
- [Authorization for kdb+](../../../docs/AUTHORIZATION.md): the model, the supported topologies, and what
  q can't enforce

In an installed copy these links don't resolve; the docs are in the
[KxSystems/kx-auth](https://github.com/KxSystems/kx-auth) repository.

## License

Apache-2.0. See [LICENSE](LICENSE), a copy of the repository's, so the module carries its own terms
when it is copied onto the module path.
