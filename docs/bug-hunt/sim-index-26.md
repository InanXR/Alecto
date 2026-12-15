# BUG-26: the pgwire recovery probe feeds an uninitialized stack byte as the startup frame's final NUL terminator
**Area:** sim/sim_sec | **File:** src/sim/sim_sec.c:652-667 | **Severity:** medium

**STATUS: FIXED — v2.1.2 release wave (92464d7): the release census took the real-code items — see the census table in the plan for each fix and gate.**

## Code
```c
653:             u8 su[16];
654:             sec_tb32(su, 16);
655:             sec_tb32(su + 4, 196608);
656:             memcpy(su + 8, "user\0", 5);
657:             su[13] = 'x'; su[14] = 0;
658:             APgwireMsg m;
659:             memset(&m, 0, sizeof m);
660:             if (a_pgwire_parse(w->pg, su, 16, &m) == 1){
661:                 w->cnt[SEC_C_PG_RECOVER]++;
662:                 free(m.body);
663:             } else {
664:                 sec_latch(w, "pg parser did not recover after reset");
665:                 return;
666:             }
```

## Why this is a bug
A well-formed pgwire StartupMessage is `len(4) + protocol(4) + name\0value\0 pairs... + final \0`. The 16-byte frame here spends: 8 header, `"user\0"` (su[8..12]), `"x\0"` (su[13..14]) — leaving **su[15]** as the required final NUL, and it is never written. The probe feeds one byte of uninitialized stack memory to the parser on every 64th batch (and on every stall flush). Consequences:

1. **MSan/valgrind-dirty read** in a harness whose whole job is parser hygiene.
2. The recovery assertion is nondeterministic-by-stack-garbage: if the parser rejects a startup message whose last byte isn't NUL, the check at 660 fails and the run latches "pg parser did not recover after reset" spuriously — a false engine bug attributed to pgwire. It happens to pass today only because the trailing garbage byte is tolerated, i.e. the probe is *also* not verifying terminator discipline.

## Reproduction / trigger
Build with `-fsanitize=memory` (or valgrind) and run the sec battery: the read at a_pgwire_parse(w->pg, su, 16, ...) reports use-of-uninitialized-value. Or poison the stack (`su[15]` ≠ 0 in a debugger) to see the latch fire.

## Suggested fix
`su[15] = 0;` after line 657.
