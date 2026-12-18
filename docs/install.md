# Installing kx.auth and kx.rbac

`kx.auth` and `kx.rbac` are q modules under KDB-X's module framework. They ship as two conda packages
on KX's `kx` channel, `q-kx-auth` and `q-kx-rbac`, released together at the same version. Both are pure
q, so one package serves every platform. Installing `q-kx-rbac` brings `q-kx-auth` with it, because
kx.rbac's administration gate and audit call into kx.auth. `q-kx-auth` installs on its own, for a host
that brings its own policy.

There are three ways to install them:

1. [qmamba](#install-with-qmamba), KX's own package manager, run from inside q.
2. [pixi](#install-with-pixi), which declares the modules in a project's `pixi.toml`.
3. [The zip](#install-from-the-zip), the fallback: an install without conda. To work on the modules
   themselves, [use a clone](#from-a-clone).

## Install with qmamba

qmamba is a package manager for kdb-x. It is currently available in a private preview capacity, and you
are welcome to try it and give feedback. To install it, follow
[qmamba's installation instructions](https://github.com/KxSystems/qmamba/blob/main/README.md#installation).
On macOS you may need to clear Apple's quarantine attribute from qmamba's `.so` with
`xattr -d com.apple.quarantine`, as those instructions show.

On first use qmamba creates its root prefix, installs some base libraries into it, and prints the command
to restart q with. That command sets `LD_LIBRARY_PATH` on Linux, or `DYLD_LIBRARY_PATH` on macOS, to the
root prefix's `lib`, and you start q that way from then on. qmamba's
[configuration options](https://github.com/KxSystems/qmamba/blob/main/docs/configuration-options.md#ld_library_path--dyld_library_path)
explain why.

Then create an environment, activate it, and install `q-kx-rbac`, which brings `q-kx-auth`:

```q
q)qmamba:use`kx.qmamba
q)qmamba.create "auth"
q)qmamba.activate "auth"
q)qmamba.install (`SPECS`CHANNEL)!(enlist "q-kx-rbac"; enlist "kx")
q).kx.auth:use`kx.auth
q).kx.rbac:use`kx.rbac
```

Install `q-kx-auth` instead if you only want kx.auth. `activate` puts the environment's modules on q's
search path for this session, ahead of `$QHOME/mod`, so there is no `QPATH` to set. An activation lasts
for the q session it ran in, so in each new session start q with the library path from qmamba's first
run, and activate the environment again before you load the modules.

## Install with pixi

Since the kdb-x modules are published to a standard conda channel, kx.auth and kx.rbac can also be
installed with one of the many standard conda tools, such as [pixi](https://pixi.sh). pixi keeps the
dependencies and channels in a `pixi.toml`, so a project's environment is declared in one file:

```toml
[workspace]
name = "my-app"
channels = ["kx", "conda-forge"]
channel-priority = "strict"
platforms = ["linux-64", "osx-arm64"]

[activation.env]
QPATH = "$CONDA_PREFIX/lib/q/mod"

[dependencies]
q-kx-rbac = "*"
```

List the platforms you run on. Strict channel priority means a package found on `kx` is never taken from
conda-forge instead. The `QPATH` line is the part that makes the modules load. The packages install them
under the environment's `lib/q/mod`, as `kx/auth/` and `kx/rbac/`, and nothing in either package puts
that directory on q's module path, so the activation line does it. Set this way, `QPATH` replaces q's
default module root, `$QHOME/mod`, rather than adding to it. Every module your project loads then comes
from the environment, and nothing undeclared falls back to the KDB-X install.

Install the environment and start q in it:

```bash
pixi install
pixi run q
```

`pixi run` puts the environment in front of your own `PATH`, so `q` is still your KDB-X binary, and the
activation sets `QPATH` each time.

## Install from the zip

Each GitHub release of [KxSystems/kx-auth](https://github.com/KxSystems/kx-auth/releases) carries a zip
of both modules, laid out as `kx/auth/` and `kx/rbac/`. Unzip it into `~/.kx/mod`:

```bash
mkdir -p "$HOME/.kx/mod"
unzip <release-zip> -d "$HOME/.kx/mod"
export QPATH="$QPATH:$HOME/.kx/mod"
```

`$HOME/.kx/mod/kx` is the recommended home for KX modules: it avoids clashes with modules of your own,
and lets KX modules find each other. Keep `$HOME/.kx/mod` on `QPATH` in each shell, for example by adding
the `export` to your `.bashrc`.

## From a clone

To work on the modules, use a clone of the repository. Its `modules/` directory holds both, as
`kx/auth/` and `kx/rbac/`. Link them onto the module path, so edits are live:

```bash
git clone https://github.com/KxSystems/kx-auth.git
cd kx-auth
mkdir -p ~/.kx/mod/kx
ln -sfn "$PWD/modules/kx/auth" ~/.kx/mod/kx/auth
ln -sfn "$PWD/modules/kx/rbac" ~/.kx/mod/kx/rbac
export QPATH="$QPATH:$HOME/.kx/mod"
```

Copy them with `cp -r` instead for an install that doesn't follow the clone. There is nothing to build.

## Prerequisites

- A licensed KDB-X `q` on your `PATH`. No package installs q or its licence. The modules use KDB-X's
  module framework, so they don't load on kdb+ 4.x.
- Nothing else for the modules themselves: no shared objects and no network calls.
- [aimeta](https://github.com/KxSystems/aimeta), only if you use declared authorization (`protect` and
  `loadAnnotations`). It's a soft dependency, so neither package brings it, and a host that only uses
  explicit checks never loads it.

## Checking it works

Load both modules, declare a grant, install the policy, and ask it two questions:

```q
q).kx.auth:use`kx.auth
q).kx.rbac:use`kx.rbac
q).kx.rbac.grant[`trader;`read;`data.trades]
1
q).kx.auth.setPolicy .kx.rbac.policy[]
q).kx.rbac.check[`sub`groups!(`alice;enlist`trader);`read;`data.trades]
1b
q).kx.rbac.check[`sub`groups!(`bob;enlist`viewer);`read;`data.trades]
0b
```

With only kx.auth installed, install a policy of your own and bind a principal in the same session:

```q
q).kx.auth:use`kx.auth
q).kx.auth.setPolicy[{[p;a;r](a=`assert)and r=`kx.identity}]
q).kx.auth.bind[`sub`groups!(`alice;enlist`trader)]
q).kx.auth.current[]`sub
`alice
```

If `use` fails with a module-not-found error, the modules aren't on q's search path: activate the qmamba
environment, start q with `pixi run q`, or check that `QPATH` includes `$HOME/.kx/mod`.

## Next steps

- [Setting up a host](AUTHORIZATION.md#setting-up-a-host): the startup script, its grants and its
  handlers.
- The references for [kx.auth](auth/reference.md) and [kx.rbac](rbac/reference.md).
- The optional `kx auth` CLI is a separate Python install, `uv tool install 'kx-auth-cli[qipc]'`; see
  [its README](../packages/kx-auth-cli/README.md#install).
