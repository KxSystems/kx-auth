/ recipe/load-test.q -- the load test for the installed q-kx-auth and q-kx-rbac packages. It needs q (KDB-X)
/ and a licence. Run it in a fresh environment holding q-kx-rbac, which brings q-kx-auth, with QPATH at that
/ environment's module root alone:
/ .
/     QPATH=<env>/lib/q/mod q recipe/load-test.q -q
/ .
/ This script never sets .Q.m.SP, so it finds the modules only where the packages installed them. It prints
/ one "ok <name>" or "FAIL <name> - <why>" line per check, then exits 0 if every check passed and 1
/ otherwise. Each check passes only on the outcome docs/install.md ("Checking it works") documents.
/ .
/ NB avoid lone-'/' lines in q source -- they start a block comment to EOF.

.t.pkg.failed:0b;
.t.pkg.check:{[name;f]
  e:@[{[g] g[]; `ok}; f; {x}];
  if[not `ok~e; .t.pkg.failed::1b];
  -1 $[`ok~e; "ok ",string name; "FAIL ",(string name)," - ",$[10h=type e; e; -3!e]]; };

-1 "QPATH=",getenv`QPATH;

.t.pkg.check[`kxAuthLoadsFromQPATH; {[] .kx.auth::use`kx.auth}];
.t.pkg.check[`kxRbacLoadsFromQPATH; {[] .kx.rbac::use`kx.rbac}];

.t.pkg.check[`aGrantAllowsAndNoGrantDenies; {[]
  if[not 1~.kx.rbac.grant[`trader;`read;`data.trades]; '"grant didn't add one row"];
  .kx.auth.setPolicy .kx.rbac.policy[];
  if[not .kx.rbac.check[`sub`groups!(`alice;enlist`trader);`read;`data.trades]; '"a granted group was denied"];
  if[.kx.rbac.check[`sub`groups!(`bob;enlist`viewer);`read;`data.trades]; '"an ungranted group was allowed"];
  }];

-1 "done";
exit `int$.t.pkg.failed
