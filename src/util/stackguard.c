/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* stackguard.c — 0.0.2 β-3 (amendment A25): the sigaltstack crash
 * handler that converts stack exhaustion into the cataloged 54001
 * statement_too_complex error (ALECTO-E0032) instead of a raw
 * SIGSEGV.
 *
 * THE MECHANISM (Sentry's sigaltstack doctrine, cited by the plan):
 * a stack overflow raises SIGSEGV while the faulting thread's stack
 * pointer is INSIDE the guard page — a signal handler entered on that
 * same stack would itself overflow. sigaltstack gives the handler a
 * private alternate stack, so it can run, classify the fault, and
 * exit deliberately.
 *
 * THE CLASSIFICATION: at install time the guard records the calling
 * thread's stack bounds (pthread_attr_getstack). A fault is a stack
 * exhaustion iff its address lands inside the recorded window widened
 * by one guard-page slack BELOW the low end (the guard page is
 * typically 1 MiB, but the fault address sits a page inside it —
 * the widened window keeps the test honest on both 4K and 64K pages).
 * Everything else — heap wild pointers, mprotect'd JIT pages, NULL
 * derefs — re-raises with default disposition: this guard must never
 * swallow a real memory-safety bug. ASAN builds skip install entirely
 * (the addressable/poisoned classification is ASan's own job).
 *
 * THE EXIT: async-signal-safe discipline — write(2) the cataloged
 * line, then _exit(A_STACKGUARD_EXIT). No allocation, no printf, no
 * longjmp: a database process that overflowed its stack mid-query
 * cannot safely unwind arbitrary frames; the honest outcome is the
 * cataloged death, observable by the harness that spawned it. */

/* CDEFS carries -D_GNU_SOURCE tree-wide (Makefile); no in-file define. */
#include "stackguard.h"
#include "error.h"

#include <pthread.h>
#include <signal.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#if defined(__SANITIZE_ADDRESS__)
#  define A_STACKGUARD_ASAN 1
#elif defined(__has_feature)
#  if __has_feature(address_sanitizer)
#    define A_STACKGUARD_ASAN 1
#  endif
#endif

/* the recorded window (main thread; the codebase's single-thread law) */
static uintptr_t g_stack_lo, g_stack_hi;
static int g_armed;

int a_stackguard_armed(void){ return g_armed; }

static void stackguard_exit(void){
    /* the cataloged face of the death: ALECTO-E0032 / 54001, the
     * stackguard marker, and the one-line rendered contract. write(2)
     * is async-signal-safe; the strings are static; the loop rides
     * short-write tolerance (and satisfies glibc's warn_unused_result
     * law with a real check, not a cast). */
    static const char line[] =
        "ALECTO-E0032 (54001 statement too complex): stack depth limit "
        "exceeded — sigaltstack guard converted a stack overflow "
        "(A25)\n";
    size_t off = 0;
    while (off < sizeof line - 1){
        ssize_t n = write(2, line + off, sizeof line - 1 - off);
        if (n <= 0) break;
        off += (size_t)n;
    }
    _exit(A_STACKGUARD_EXIT);
}

static void stackguard_handler(int sig, siginfo_t* si, void* uc){
    (void)uc;
    uintptr_t addr = (uintptr_t)(si ? si->si_addr : NULL);
    /* the widened stack window: [lo - slack, hi). slack = the guard
     * region below the recorded low end; 2 MiB covers the default
     * 1 MiB guard page plus the fault-address landing zone. */
    const uintptr_t slack = 2u << 20;
    int in_stack_window =
        g_stack_lo != 0 &&
        addr >= (g_stack_lo > slack ? g_stack_lo - slack : 0) &&
        addr <  g_stack_hi;
    if (!in_stack_window){
        /* not stack exhaustion: restore default disposition and
         * re-raise — never mask a real memory fault (the guard's own
         * contract, above). The handler entered with the signal
         * BLOCKED (no SA_NODEFER, on purpose — no reentry), so the
         * unblock must precede the re-raise or raise(2) would pend
         * against the mask and the _exit(139) fallback would turn a
         * crash into a clean exit — the exact masking this leg forbids. */
        struct sigaction dfl;
        memset(&dfl, 0, sizeof dfl);
        dfl.sa_handler = SIG_DFL;
        (void)sigaction(sig, &dfl, NULL);
        sigset_t omask;
        sigset_t one;
        (void)sigemptyset(&one);
        (void)sigaddset(&one, sig);
        (void)sigprocmask(SIG_UNBLOCK, &one, &omask);
        raise(sig);
        _exit(139);   /* unreachable; the re-raise is fatal */
    }
    stackguard_exit();
}

int a_stackguard_install(void){
    if (g_armed) return 0;
#ifdef A_STACKGUARD_ASAN
    return -1;   /* ASan classifies faults itself; never intercept */
#endif
    pthread_attr_t a;
    /* the LIVE thread's bounds, not a default attr's: plain
     * pthread_attr_init yields stackaddr NULL (the default stack) and
     * the window check would have nothing to compare against.
     * pthread_getattr_np (glibc, _GNU_SOURCE — tree-wide via CDEFS)
     * populates the attr from the calling thread's REAL mapping. */
    if (pthread_getattr_np(pthread_self(), &a) != 0) return -1;
    void* base = NULL; size_t sz = 0;
    if (pthread_attr_getstack(&a, &base, &sz) != 0){
        pthread_attr_destroy(&a);
        return -1;
    }
    pthread_attr_destroy(&a);
    if (!base || !sz) return -1;
    g_stack_lo = (uintptr_t)base;
    g_stack_hi = (uintptr_t)base + (uintptr_t)sz;

    /* the alternate stack: 4 x SIGSTKSZ-class block, mmap'd fresh so
     * it is not shared with any other use; MNL keeps the size law
     * explicit on the exotic 64K-page ARMs (PENDING-ARM-HARDWARE). */
    size_t ssz = 4u * (size_t)1024u * 1024u;
    stack_t ss;
    memset(&ss, 0, sizeof ss);
    ss.ss_sp = mmap(NULL, ssz, PROT_READ | PROT_WRITE,
                    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (ss.ss_sp == MAP_FAILED) return -1;
    ss.ss_size = ssz;
    ss.ss_flags = 0;
    if (sigaltstack(&ss, NULL) != 0) return -1;

    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = stackguard_handler;
    sa.sa_flags = SA_SIGINFO | SA_ONSTACK;
    (void)sigemptyset(&sa.sa_mask);
    if (sigaction(SIGSEGV, &sa, NULL) != 0) return -1;
    if (sigaction(SIGBUS, &sa, NULL) != 0) return -1;
    g_armed = 1;
    return 0;
}
