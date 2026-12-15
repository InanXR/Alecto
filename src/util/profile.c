/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* profile.c — 0.0.2 item 59: the built-in sampling profiler.
 *
 * SIGPROF-driven (setitimer(ITIMER_PROF)): the handler runs on the
 * process's CPU time, captures the interrupted PC from the ucontext,
 * and walks the frame-pointer chain (bounded, async-signal-safe: only
 * preallocated statics, no malloc, no locks — the single-threaded
 * serving law's signal twin). The dump renders the FOLDED format
 * ("frame;frame;frame count" — the flamegraph-tools input), with raw
 * PCs when no symbolizer is available: symbolization is the
 * operator's addr2line step (the honest zero-dep boundary — no
 * unwinder library, no in-process debug info).
 *
 * The knobs: ALECTO_PROF_HZ arms the sampler at boot (the daemon
 * route /debug/profile renders the histogram); default off = zero
 * cost beyond two config reads. a_profile_start/stop/dump are the
 * test surface. The overhead law: the handler is ~30 instructions +
 * the bounded walk; the measured ceiling rides the report.
 */
#include "profile.h"
#include <signal.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define A_PROF_DEPTH   32u        /* frames per sample (the walk cap) */
#define A_PROF_SLOTS   4096u      /* distinct stack fingerprints */
#define A_PROF_MASK    (A_PROF_SLOTS - 1)

typedef struct AProfSample {
    u64 pcs[A_PROF_DEPTH];
    u32 depth;
    u64 count;
} AProfSample;

static volatile u64 g_prof_samples;
static volatile u64 g_prof_running;
static AProfSample g_prof_slots[A_PROF_SLOTS];
static struct sigaction g_prof_old_sa;
static int g_prof_armed;
static u32 g_prof_hz;
/* the walk guard: the frame chain must stay inside this window
 * (captured at start — the main thread's stack). A frame-pointer
 * chain that walks off the stack (leaf-optimized libc frames read
 * garbage rbp) SEGFAULTS the handler; the guard turns that into a
 * truncated sample. */
static u64 g_prof_stack_lo, g_prof_stack_hi;

/* hash a stack fingerprint: FNV over the PCs */
static u32 prof_hash(const u64* pcs, u32 depth){
    u64 h = 1469598103934665603ull;
    for (u32 i = 0; i < depth; i++){
        h ^= pcs[i];
        h *= 1099511628211ull;
    }
    return (u32)(h >> 32) & A_PROF_MASK;
}

static void prof_handler(int sig, siginfo_t* si, void* uc){
    (void)sig; (void)si;
    if (!g_prof_running) return;
    ucontext_t* u = (ucontext_t*)uc;
    AProfSample tmp;
    memset(&tmp, 0, sizeof tmp);
    /* the interrupted PC */
#if defined(__x86_64__)
    tmp.pcs[0] = (u64)u->uc_mcontext.gregs[REG_RIP];
#elif defined(__aarch64__)
    tmp.pcs[0] = (u64)u->uc_mcontext.pc;
#else
    tmp.pcs[0] = 0;
#endif
    tmp.depth = 1;
    /* the frame-pointer walk: rbp on x86-64, x29 on aarch64 — bounded,
     * best-effort (leaf-less builds produce the PC-only sample) */
#if defined(__x86_64__)
    u64 fp = (u64)u->uc_mcontext.gregs[REG_RBP];
    for (u32 i = 1; i < A_PROF_DEPTH && g_prof_running; i++){
        if (fp < g_prof_stack_lo || fp >= g_prof_stack_hi || (fp & 7))
            break;
        u64 ret;
        /* [fp+8] = the return address; memcpy: the async-signal-safe read */
        memcpy(&ret, (void*)(fp + 8), sizeof ret);
        if (ret < 0x1000) break;
        tmp.pcs[i] = ret;
        tmp.depth++;
        memcpy(&fp, (void*)fp, sizeof fp);
    }
#elif defined(__aarch64__)
    u64 fp = (u64)u->uc_mcontext.regs[29];
    for (u32 i = 1; i < A_PROF_DEPTH && g_prof_running; i++){
        if (fp < g_prof_stack_lo || fp >= g_prof_stack_hi || (fp & 7))
            break;
        u64 ret;
        memcpy(&ret, (void*)(fp + 8), sizeof ret);
        if (ret < 0x1000) break;
        tmp.pcs[i] = ret;
        tmp.depth++;
        memcpy(&fp, (void*)fp, sizeof fp);
    }
#endif
    /* fold into the histogram (the slot is static, the handler is
     * single-threaded by the kernel's signal discipline) */
    u32 h = prof_hash(tmp.pcs, tmp.depth);
    for (u32 probe = 0; probe < 8; probe++){
        AProfSample* s = &g_prof_slots[(h + probe) & A_PROF_MASK];
        if (s->count == 0){
            /* claim the empty slot */
            for (u32 i = 0; i < tmp.depth; i++) s->pcs[i] = tmp.pcs[i];
            s->depth = tmp.depth;
            s->count = 1;
            break;
        }
        if (s->depth == tmp.depth){
            u32 same = 1;
            for (u32 i = 0; i < tmp.depth; i++)
                if (s->pcs[i] != tmp.pcs[i]){ same = 0; break; }
            if (same){
                s->count++;
                break;
            }
        }
    }
    g_prof_samples++;
}

int a_profile_start(u32 hz){
    if (g_prof_armed) return A_ERR_BUSY;
    if (!hz || hz > 10000u) return A_ERR_TOOBIG;
    memset(g_prof_slots, 0, sizeof g_prof_slots);
    g_prof_samples = 0;
    /* capture the stack window (8 MB below the current frame: the main
     * thread's stack; the guard law above) */
    {
        u64 anchor = (u64)(uintptr_t)&hz;
        g_prof_stack_lo = anchor > (8ull << 20)
                        ? anchor - (8ull << 20) : 0x1000;
        g_prof_stack_hi = anchor + (1ull << 20);
    }
    struct sigaction sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_sigaction = prof_handler;
    sa.sa_flags = SA_SIGINFO | SA_RESTART;
    sigemptyset(&sa.sa_mask);
    if (sigaction(SIGPROF, &sa, &g_prof_old_sa) != 0) return A_ERR_IO;
    struct itimerval it;
    it.it_interval.tv_sec = 0;
    it.it_interval.tv_usec = 1000000u / (suseconds_t)hz;
    it.it_value = it.it_interval;
    if (setitimer(ITIMER_PROF, &it, NULL) != 0){
        sigaction(SIGPROF, &g_prof_old_sa, NULL);
        return A_ERR_IO;
    }
    g_prof_hz = hz;
    g_prof_running = 1;
    g_prof_armed = 1;
    return A_OK;
}

void a_profile_stop(void){
    if (!g_prof_armed) return;
    g_prof_running = 0;
    struct itimerval it;
    memset(&it, 0, sizeof it);
    setitimer(ITIMER_PROF, &it, NULL);
    sigaction(SIGPROF, &g_prof_old_sa, NULL);
    g_prof_armed = 0;
}

u64 a_profile_samples(void){
    return g_prof_samples;
}

/* the folded dump: "frame;frame;... count" per line, count-descending;
 * frames render as hex PCs (addr2line is the operator's step). Returns
 * the bytes written or (u32)A_ERR_TOOBIG. */
u32 a_profile_dump(char* buf, u32 cap){
    if (!buf || cap < 64u) return (u32)A_ERR_TOOBIG;
    u32 off = 0;
    u64 total = 0;
    for (u32 i = 0; i < A_PROF_SLOTS; i++)
        total += g_prof_slots[i].count;
    int n = snprintf(buf, cap,
        "# alecto profile: samples=%llu hz=%u (folded stacks; frames "
        "are PCs — symbolize with addr2line)\n",
        (unsigned long long)total, g_prof_hz);
    if (n < 0 || (u32)n >= cap) return (u32)A_ERR_TOOBIG;
    off = (u32)n;
    /* count-descending: insertion over the nonzero slots (bounded) */
    for (u32 pass = 0; pass < A_PROF_SLOTS; pass++){
        u64 best = 0;
        u32 bi = A_PROF_SLOTS;
        for (u32 i = 0; i < A_PROF_SLOTS; i++){
            if (g_prof_slots[i].count > best){
                best = g_prof_slots[i].count;
                bi = i;
            }
        }
        if (bi == A_PROF_SLOTS || !best) break;
        AProfSample* s = &g_prof_slots[bi];
        char line[64 * A_PROF_DEPTH];
        u32 lo = 0;
        for (u32 i = 0; i < s->depth; i++){
            int w = snprintf(line + lo, sizeof line - lo, "%s0x%llx",
                             i ? ";" : "",
                             (unsigned long long)s->pcs[i]);
            if (w < 0 || (u32)w >= sizeof line - lo) break;
            lo += (u32)w;
        }
        int w2 = snprintf(line + lo, sizeof line - lo, " %llu\n",
                          (unsigned long long)s->count);
        if (w2 < 0) break;
        lo += (u32)w2;
        if (off + lo >= cap) break;         /* the cap law: truncate */
        memcpy(buf + off, line, lo);
        off += lo;
        s->count = 0;                        /* consumed */
    }
    return off;
}
