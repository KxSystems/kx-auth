/ tests/rbac-threads-child.q -- kx.rbac's decision on q SECONDARY threads. Run from `public/`, started with
/ `-s 4` by tests/bench.q, because q fixes the secondary-thread count at start-up.
/ .
/ q refuses a global assignment off the main thread ('noupdate), and `applicable` used to write its memo on
/ every miss, so a gateway checking permissions inside a peach worker failed with `noupdate: . memo`. Off the
/ main thread the memo is now read but never written. Three things must hold there:
/   1. a decision made on a thread equals the one made on the main thread (warm memo);
/   2. the same with a COLD memo, where a thread has to compute and cannot cache;
/   3. a STALE memo (the policy version moved, only the main thread may reset it) is bypassed, not read,
/      so a thread never answers from a grant set that has since changed.
/ .
/ Prints "RBAC-THREAD OK" on stderr and exits 0, or "RBAC-THREAD FAIL: why" and exits 1.
/ .
/ NB avoid lone-'/' lines in q source -- they start a block comment to EOF.

\l modules/kx/auth/init.q
.kx.auth:export;
\l modules/kx/rbac/init.q

die:{[s] -2 "RBAC-THREAD FAIL: ",s; exit 1};
if[0=system "s"; die "started without secondary threads (needs -s 4)"];

grants:{[rows] grantStore::presplit rows};
/ a top-level `x::y` in a script DEFINES A VIEW in q, which a thread cannot evaluate ('threadview), so the
/ version bump is a function: inside one, `::` is the global assignment it looks like.
bump:{policyVersion::policyVersion+1};
p:`sub`groups!(`u; enlist `traders);
/ four decisions that do not assign anything: two granted, two not
want:{[p] (decide[p;`read;`db.trades]; decide[p;`write;`db.quotes]; decide[p;`read;`db.ops]; decide[p;`write;`db.trades])};

/ An uncaught error in a q script prints and then q exits 0 at EOF on stdin, so the verdict cannot be the exit
/ code of a bare script: the whole run is trapped and any signal becomes a FAIL line and exit 1.
run:{[]
  grants ([] grp:`traders`traders`ops; act:`read`write`read; res:`db.trades`db.quotes`db.ops);
  invalidate[];
  m:want p;
  if[not m~1100b; die "the main-thread answers were wrong: ",-3!m];
  / 1. warm memo: the main thread has cached (traders;read) and (traders;write)
  t:{[x] want `sub`groups!(`u; enlist `traders)} peach til 4;
  if[not all t~\:m; die "a threaded decision differed from the main thread (warm memo): ",-3!t];
  / 2. cold memo: a thread must compute the miss, and must not signal
  invalidate[];
  t:{[x] want `sub`groups!(`u; enlist `traders)} peach til 4;
  if[not all t~\:m; die "a threaded decision differed from the main thread (cold memo): ",-3!t];
  / 3. stale memo: warm it, change the grants, bump the version WITHOUT resetting the memo
  want p;
  grants ([] grp:enlist `traders; act:enlist `read; res:enlist `db.ops);
  bump[];
  t:{[x] (decide[`sub`groups!(`u; enlist `traders);`read;`db.ops]; decide[`sub`groups!(`u; enlist `traders);`read;`db.trades])} peach til 4;
  if[not all t~\:10b; die "a thread answered from a stale memo: ",-3!t];
  };

@[run; ::; {[e] die "signalled: ",e}];
-2 "RBAC-THREAD OK";
exit 0
