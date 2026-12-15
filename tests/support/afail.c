/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* afail.c — 0.0.2 β-3 (amendment A24): the deterministic malloc-failure
 * injector. Built as bin/libafail.so and LD_PRELOADed by the OOM
 * battery (tests/test_oomfail.c) — a DEV TOOL, never a product link
 * dependency: the release binaries never see it unless the harness
 * arms it.
 *
 * THE CONTRACT (A24's gate):
 *   ALECTO_FAIL_ALLOC=<N>    fail the Nth allocation (1-based, counted
 *                            from the constructor's first completed
 *                            malloc — the counter's zero point is
 *                            process-local and run-stable: same binary,
 *                            same libc, same env, same N → identical
 *                            failure point, every run).
 *   ALECTO_FAIL_ALLOC_ONCE=0 (default) fail ONLY the Nth.
 *   ALECTO_FAIL_ALLOC_ONCE=1 fail the Nth, then re-arm: every call
 *                            past N fails (the OOM-storm arm; for
 *                            probing sustained-degradation behavior).
 *
 * BEHAVIOR LAW: the failed allocation returns NULL. Nothing else
 * changes: free/realloc of live blocks pass through untouched
 * (failing free is not an allocation failure; failing realloc of an
 * existing block must not leak — realloc(p,n) failure leaves p valid,
 * which is the contract the engine's callers already honor or are
 * about to learn to).
 *
 * BOOTSTRAP DISCIPLINE: dlsym(RTLD_NEXT, ...) itself allocates on some
 * libcs. The classic self-contained initial realloc dance handles it
 * (a static bootstrap buffer + a bootstrapping flag); glibc 2.34+
 * resolve dlsym without malloc in practice, but the dance stays — the
 * shim must be correct on every libc, not just this box's.
 *
 * SINGLE-THREAD LAW: the counters are plain u64s — the battery is
 * single-threaded per the codebase's serving law; a threaded process
 * preloading this shim gets sequence noise (documented, not guarded:
 * the deterministic gate is the single-threaded battery). */

/* CDEFS carries -D_GNU_SOURCE tree-wide (Makefile); no in-file define */
#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef void* (*fn_malloc_t)(size_t);
typedef void* (*fn_calloc_t)(size_t, size_t);
typedef void* (*fn_realloc_t)(void*, size_t);
typedef void* (*fn_memalign_t)(size_t, size_t);
typedef void  (*fn_free_t)(void*);

static fn_malloc_t   real_malloc;
static fn_calloc_t   real_calloc;
static fn_realloc_t  real_realloc;
static fn_memalign_t real_memalign;

/* -pedantic forbids the direct void*→fn* cast dlsym returns (POSIX
 * blesses it; ISO C does not). The POSIX-recommended bridge: copy the
 * bytes through a temp — identical semantics, no cast. */
static void resolve_fn(const char* name, void* slot, size_t slot_sz){
    void* sym = dlsym(RTLD_NEXT, name);
    if (sym) memcpy(slot, &sym, slot_sz);
}

static unsigned long long g_fail_at;     /* 0 = disarmed */
static int g_storm;                      /* re-arm after the hit */
static unsigned long long g_count;       /* allocations since boot */
static int g_boot;                       /* bootstrap-in-progress */

/* the bootstrap heap: dlsym(RTLD_NEXT) may malloc; requests during
 * resolution are served from this static arena, then handed to the
 * real allocator once it exists (the classic two-step). */
static char  g_bootbuf[65536];
static size_t g_bootused;

static void* boot_alloc(size_t n){
    if (g_bootused + n > sizeof g_bootbuf) return NULL;
    void* p = g_bootbuf + g_bootused;
    g_bootused += (n + 15) & ~(size_t)15;
    return p;
}

static void afail_init(void){
    if (real_malloc) return;
    g_boot = 1;
    resolve_fn("malloc",   &real_malloc,   sizeof real_malloc);
    resolve_fn("calloc",   &real_calloc,   sizeof real_calloc);
    resolve_fn("realloc",  &real_realloc,  sizeof real_realloc);
    resolve_fn("aligned_alloc", &real_memalign, sizeof real_memalign);
    if (!real_malloc || !real_calloc || !real_realloc || !real_memalign){
        /* resolution failed — a preload shim with no RTLD_NEXT beneath
         * it CANNOT pass through. Die loudly: a broken injector must
         * never pretend to work (the battery would read its own
         * failure as engine findings). */
        const char msg[] = "afail: dlsym(RTLD_NEXT) failed — shim broken\n";
        ssize_t wres = write(2, msg, sizeof msg - 1);
        (void)wres;
        _exit(90);
    }
    g_boot = 0;
    const char* n = getenv("ALECTO_FAIL_ALLOC");
    if (n && *n) g_fail_at = strtoull(n, NULL, 10);
    const char* once = getenv("ALECTO_FAIL_ALLOC_ONCE");
    g_storm = (once && once[0] == '1' && !once[1]) ? 1 : 0;
    if (g_fail_at == 0){
        /* disarmed explicitly (or never armed): say so once on stderr
         * so a mis-wired battery run cannot silently measure nothing */
        const char* probe = getenv("ALECTO_FAIL_PROBE");
        if (probe && probe[0] == '1')
            fprintf(stderr, "afail: disarmed (ALECTO_FAIL_ALLOC unset)\n");
    }
}

/* the verdict: 1 = this allocation must fail */
static int afail_should_fail(void){
    if (!g_fail_at) return 0;
    g_count++;
    if (g_count < g_fail_at) return 0;
    if (g_count == g_fail_at){
        if (!g_storm) g_fail_at = 0;   /* one-shot: re-disarm */
        return 1;
    }
    return g_storm ? 1 : 0;
}

void* malloc(size_t n){
    if (!real_malloc) afail_init();
    if (g_boot) return boot_alloc(n);
    if (afail_should_fail()) return NULL;
    return real_malloc(n);
}

void* calloc(size_t a, size_t b){
    if (!real_calloc) afail_init();
    if (g_boot) return boot_alloc(a * b);
    if (afail_should_fail()) return NULL;
    return real_calloc(a, b);
}

void* realloc(void* p, size_t n){
    if (!real_realloc) afail_init();
    if (g_boot) return boot_alloc(n);
    if (afail_should_fail()) return NULL;  /* p stays valid: the caller
                                             * law for realloc failure */
    return real_realloc(p, n);
}

void* aligned_alloc(size_t al, size_t n){
    if (!real_memalign) afail_init();
    if (g_boot) return boot_alloc(n);
    if (afail_should_fail()) return NULL;
    return real_memalign(al, n);
}

void free(void* p){
    /* free NEVER fails and never counts — pass through. A pointer into
     * the bootstrap arena is a no-op (the arena dies with the
     * process; it exists only for the dlsym window). */
    static fn_free_t real_free;
    if (!real_free){
        void* sym = dlsym(RTLD_NEXT, "free");
        if (sym) memcpy(&real_free, &sym, sizeof real_free);
    }
    uintptr_t ip = (uintptr_t)p;
    if (ip >= (uintptr_t)g_bootbuf &&
        ip < (uintptr_t)g_bootbuf + sizeof g_bootbuf)
        return;
    real_free(p);
}

/* the constructor: nothing else — resolution is lazy on the first
 * allocation, which is the deterministic zero point (glibc's own
 * pre-main allocations run through here too, before the counter is
 * armed — they are part of the count, which keeps N stable). */
__attribute__((constructor))
static void afail_ctor(void){ afail_init(); }
