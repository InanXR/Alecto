/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "twheel.h"
#include <stdlib.h>
#include <stdio.h>

typedef struct Ev { u64 when; u64 seq; void* self; ATimerFn fn; } Ev;
struct ATimers { Ev* h; size_t n, cap; u64 seq; };

/* v2.1.2 (bug-hunt U2/U3 + engine-27): the timer heap is the raft tick
 * chain — a silently dropped add (OOM returned void) left the node a
 * zombie: no elections, no heartbeats, no B15 commit driver, and nothing
 * re-armed it. The add now returns int and the constructor checks both
 * allocations; callers fail-stop on failure (the schedule_timer poison
 * path in raft.c). */
ATimers* a_timers_new(void){
    ATimers* t = (ATimers*)calloc(1,sizeof(ATimers));
    if (!t) return NULL;
    t->cap = 64;
    t->h = (Ev*)calloc(t->cap, sizeof(Ev));
    if (!t->h){ free(t); return NULL; }
    return t;
}
void a_timers_free(ATimers* t){ if(t){ free(t->h); free(t);} }
void a_timers_clear(ATimers* t){ t->n = 0; }

static int ev_less(const Ev* a, const Ev* b){
    if (a->when != b->when) return a->when < b->when;
    return a->seq < b->seq;
}

static void heap_up(ATimers* t, size_t i){
    while (i){
        size_t p = (i-1)/2;
        if (ev_less(&t->h[i], &t->h[p])){
            Ev tmp = t->h[i]; t->h[i] = t->h[p]; t->h[p] = tmp;
            i = p;
        } else break;
    }
}
static void heap_down(ATimers* t, size_t i){
    for (;;){
        size_t l = 2*i+1, r = l+1, s = i;
        if (l < t->n && ev_less(&t->h[l], &t->h[s])) s = l;
        if (r < t->n && ev_less(&t->h[r], &t->h[s])) s = r;
        if (s==i) break;
        Ev tmp = t->h[i]; t->h[i] = t->h[s]; t->h[s] = tmp;
        i = s;
    }
}

int a_timers_add(ATimers* t, u64 when, void* self, ATimerFn fn){
    if (!t || !fn) return A_ERR_IO;
    if (t->n == t->cap){
        size_t nc = t->cap*2;
        Ev* nh = (Ev*)realloc(t->h, nc*sizeof(Ev));
        if (!nh) return A_ERR_NOMEM;      /* loud: caller fail-stops */
        t->h = nh; t->cap = nc;
    }
    t->h[t->n] = (Ev){ when, ++t->seq, self, fn };
    heap_up(t, t->n);
    t->n++;
    return A_OK;
}

u64 a_timers_next(ATimers* t){
    return (t && t->n) ? t->h[0].when : 0;
}

void a_timers_run_due(ATimers* t, u64 now){
    while (t->n && t->h[0].when <= now){
        Ev e = t->h[0];
        t->h[0] = t->h[--t->n];
        heap_down(t, 0);
        e.fn(e.self, now);
    }
}

int a_timers_pending(ATimers* t){ return t && t->n != 0; }
