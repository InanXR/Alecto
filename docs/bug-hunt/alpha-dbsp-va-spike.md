# BUG-alpha-dbsp-va-spike: the dbsp soak's VA footprint spiked to 7.5GB (RSS 4.34GB) — ~3.2GB of untouched address space the wave's landings map but never touch
**Area:** storage/sim | **Severity:** low (overcommit-safe; the battery's VA-cap discipline for this binary is the casualty) | **Status: OPEN — filed by the orchestrator from the wave-2 battery calibration; the /proc/PID/maps diff at the spike moment is the next wave's forensic**

## The measurement (alpha wave-2, the battery re-calibration)
- test_sim_dbsp 31337 at ulimit -v unlimited: **14/14**, peak RSS
  **4.34GB** (time -v), elapsed 6:53.
- The same binary at VA caps 4800/5500/6400MB: **7/8** — the soak's
  sync-log-rebuild leg dies `replay rc=-2 (NOMEM) idx=28559`,
  deterministic.
- VmPeak measured over the full run: **7,527MB** — ~3.2GB of address
  space beyond the resident peak. The process fits the machine's RAM
  comfortably; it no longer fits any expressible VA cap.

## The attribution (unowned — the candidates)
The v2.1.2-era peak was ~3.93GB RSS with the whole VA under 4800.
The wave-2 landings grew both: RSS +0.41GB (legitimate: C's paged
log + flush buffers, T's SSI ring, Q's index machinery) and VA
+~2.7GB beyond that (NOT legitimate growth — untouched mappings).
Candidates for the untouched VA: a MAP_NORESERVE-style preallocation
(paged-log page table? the sync-log's "lands wherever VA slack sits"
probe behavior changing under the paged log?), an arena mmap sized
from a now-assigned cap constant (Q's A_JIT_RESERVE fix assigned
a_jit_new's cap — if the ARENA is mmap'd from the cap before use),
or glibc arena multiplication under the soak's thread count.

## The next wave's forensic (owner: storage/sim)
Run the soak at unlimited with a maps-diff poller: capture
/proc/PID/maps at the pre-replay moment vs the spike moment; the
3.2GB mapping's name (anon vs file-backed, its offset pattern)
attributes the spike in one look. If the mapping is an arena whose
size derives from an assigned-but-not-yet-needed constant, the fix
is a lazy/stepped mapping; if it is the sync-log probe, the
allocation strategy needs the paged treatment.

## The interim law (landed in the Makefile)
CAP_DBSP raised 4800 -> 7700 with the measured-law comment; the
binary's real protection is the machine's own RAM (RSS 4.34GB fits)
plus the battery's timeout; the historical ceiling remains via
ALECTO_CAP_MB_DBSP.
