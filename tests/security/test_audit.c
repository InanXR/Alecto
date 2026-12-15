/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* test_audit.c — w-sec item 70: the hash-chained audit store's battery.
 * Standalone main; seed via argv[1] (default fixed).
 *
 * THE GATE (the plan's row): any row modification detected by chain
 * verify; retention config; audit of the auditor (the chain covers its
 * own writes — anchors are chained entries).
 *
 * Sections:
 *   1. fresh open / genesis / zero counters
 *   2. append + verify: the class set, bounds, text truncation, the
 *      per-append head advance, the manual anchor's content
 *   3. determinism: identical streams -> identical heads; reopen
 *      continuity (the seq%-cadenced anchor makes the chain a pure
 *      function of the stream, process splits included)
 *   4. the periodic anchor cadence + the audit-of-the-auditor law
 *   5. THE TAMPER SWEEP: every record, a battery of byte positions per
 *      record (class, length, actor, tenant, ts, seq, text, hash bytes)
 *      — each flip must be detected (verify refuses, or the open itself
 *      refuses the structurally broken segment), each restore must
 *      re-verify clean
 *   6. structural attacks: record deletion, reorder, duplication,
 *      header damage
 *   7. truncation: torn-tail damage under a live store (verify fails),
 *      the append-only resume (torn tail truncated at reopen, appends
 *      chain), record-boundary truncation detected against the
 *      externally recorded anchor (the honest boundary)
 *   8. segment rollover + cross-segment verify + link damage + holes +
 *      retention trim with the trust-root boundary
 *   9. fail-stop: a broken chain refuses to grow; recovery is explicit
 *  10. the default-store seam (set/emit/detach/no-op)
 *  11. the retention knobs' parsing
 */
#include "alecto.h"
#include "audit.h"
#include "crypto.h"

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static u64 g_seed = 0xA0D17;
static u32 g_pass, g_fail;
#define CK(cond, ...) do{ \
    if (!(cond)){ printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                  printf(__VA_ARGS__); printf("\n"); g_fail++; return 1; } \
    g_pass++; }while(0)
#define SEC(name) do{ printf("ok  %s\n", name); return 0; }while(0)

#define TDIR  "/tmp/alecto-test-audit"
#define SEG0  TDIR "/audit-00000.log"

static void rm_rf(const char* d){
    char cmd[300];
    snprintf(cmd, sizeof cmd, "rm -rf %s", d);
    if (system(cmd)) {}
}

/* ---- file helpers ------------------------------------------------------- */

static long fsize_of(const char* p){
    struct stat st;
    return stat(p, &st) == 0 ? (long)st.st_size : -1;
}

static u8* fslurp(const char* p, u32* n_out){
    long sz = fsize_of(p);
    if (sz < 0) return NULL;
    u8* b = (u8*)malloc((size_t)sz);
    if (!b) return NULL;
    FILE* f = fopen(p, "rb");
    if (!f){ free(b); return NULL; }
    if (fread(b, 1, (size_t)sz, f) != (size_t)sz){
        fclose(f); free(b); return NULL;
    }
    fclose(f);
    *n_out = (u32)sz;
    return b;
}

static int fspit(const char* p, const u8* b, u32 n){
    FILE* f = fopen(p, "wb");
    if (!f) return A_ERR_IO;
    int rc = fwrite(b, 1, n, f) == n ? A_OK : A_ERR_IO;
    fclose(f);
    return rc;
}

static int hexcmp(const u8 h[32], const char* hex){
    static const char H[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++){
        if (hex[2*i] != H[h[i] >> 4] || hex[2*i+1] != H[h[i] & 15]) return 0;
    }
    return 1;
}

/* record offset table of one segment: header then records */
typedef struct RecOff { u32 off, len, tl; } RecOff;
static int record_map(const u8* b, u32 n, RecOff* recs, u32 cap, u32* n_out){
    u32 off = 56, nr = 0;
    while (off + 4 <= n && nr < cap){
        u32 rl = (u32)b[off] | ((u32)b[off+1] << 8) |
                 ((u32)b[off+2] << 16) | ((u32)b[off+3] << 24);
        if (rl < 72 || off + rl > n) return A_ERR_CORRUPT;
        u32 tl = (u32)b[off+6] | ((u32)b[off+7] << 8);
        recs[nr].off = off; recs[nr].len = rl; recs[nr].tl = tl;
        nr++; off += rl;
    }
    *n_out = nr;
    return off == n ? A_OK : A_ERR_CORRUPT;
}

static u64 seg_minmax(const char* d, u64* min_out, u64* max_out){
    DIR* dp = opendir(d);
    if (!dp){ *min_out = *max_out = 0; return 0; }
    struct dirent* e;
    u64 mn = A_U64_MAX, mx = 0, n = 0;
    while ((e = readdir(dp)) != NULL){
        unsigned long long idx; int ns = 0;
        if (sscanf(e->d_name, "audit-%llu.log%n", &idx, &ns) != 1 ||
            ns != (int)strlen(e->d_name)) continue;
        if (idx < mn) mn = idx;
        if (idx > mx) mx = idx;
        n++;
    }
    closedir(dp);
    *min_out = mn == A_U64_MAX ? 0 : mn;
    *max_out = mx;
    return n;
}

static void stream_fill(AAudit* a, u64 from, u64 to, u32 cls){
    char txt[32];
    for (u64 i = from; i < to; i++){
        snprintf(txt, sizeof txt, "ev-%llu-%llu",
                 (unsigned long long)i, (unsigned long long)(i ^ 0x5A));
        (void)a_audit_event(a, cls, i, i ^ 0x5A, 1000 + i, txt);
    }
}

/* ---- 1. fresh open / genesis -------------------------------------------- */

static int s_open(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    CK(a != NULL, "open");
    u8 h[32], g[32];
    a_audit_head(a, h);
    a_sha256("alecto-audit-genesis-v1", 23, g);
    CK(memcmp(h, g, 32) == 0, "fresh head == genesis");
    CK(a_audit_entries(a) == 0, "entries 0");
    CK(a_audit_total(a) == 0, "total 0");
    CK(a_audit_anchors(a) == 0, "anchors 0");
    u64 n = 0, an = 0, bad = 99;
    CK(a_audit_verify(a, &n, h, &an, &bad) == A_OK, "empty verify");
    CK(n == 0 && an == 0 && bad == 0, "empty counters");
    CK(memcmp(h, g, 32) == 0, "verify head == genesis");
    a_audit_close(a);
    CK(a_audit_default() == NULL, "no default installed");
    a = a_audit_open(TDIR);               /* reopen: still empty */
    CK(a != NULL, "reopen");
    CK(a_audit_total(a) == 0, "reopen total 0");
    a_audit_close(a);
    CK(a_audit_open("/proc/nonexistent-audit") == NULL,
       "unwritable dir refuses");
    rm_rf(TDIR);
    SEC("audit: fresh open, genesis head, empty verify");
}

/* ---- 2. append + verify --------------------------------------------------- */

static int s_append(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    CK(a != NULL, "open");
    u8 h0[32], h1[32], h2[32];
    a_audit_head(a, h0);
    CK(a_audit_event(a, A_AUDIT_AUTH_LOGIN, 7, 3, 1000, "user=admin") == A_OK,
       "login event");
    a_audit_head(a, h1);
    CK(memcmp(h0, h1, 32) != 0, "head advanced");
    CK(a_audit_event(a, A_AUDIT_AUTH_FAIL, 0, 0, 1001, "bad proof") == A_OK,
       "fail event");
    a_audit_head(a, h2);
    CK(memcmp(h1, h2, 32) != 0, "head advanced again");
    CK(a_audit_event(a, A_AUDIT_DDL, 7, 3, 1002,
                     "create table t (id int)") == A_OK, "ddl event");
    CK(a_audit_event(a, A_AUDIT_SCOPE_GRANT, 9, 3, 1003,
                     "key=k1 scopes=rw") == A_OK, "grant event");
    CK(a_audit_event(a, A_AUDIT_DENIAL, 0, 0, 1004,
                     "origin=evil.example") == A_OK, "denial event");
    CK(a_audit_event(a, A_AUDIT_BREAK_GLASS, 1, 0, 1005,
                     "force-new-cluster") == A_OK, "break-glass rider");
    CK(a_audit_event(a, A_AUDIT_AUTH_LOGIN, 7, 3, 1006, NULL) == A_OK,
       "NULL text ok");
    CK(a_audit_event(a, 0, 0, 0, 0, "x") == A_ERR_CORRUPT, "class 0 refused");
    CK(a_audit_event(a, A_AUDIT_CLASS_MAX + 1, 0, 0, 0, "x") == A_ERR_CORRUPT,
       "class overflow refused");
    /* manual anchor (the internal class through the public append) */
    CK(a_audit_event(a, A_AUDIT_ANCHOR, 0, 0, 0, "manual") == A_OK,
       "manual anchor accepted");
    /* text truncation at the cap */
    char big[300];
    memset(big, 'z', sizeof big);
    big[0] = 'T';
    CK(a_audit_event(a, A_AUDIT_DENIAL, 1, 1, 1007, big) == A_OK,
       "oversize text accepted (truncated)");
    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "segment readable");
    RecOff recs[32]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 32, &nr) == A_OK, "record map");
    CK(nr == 9, "nine records: 8 events + anchor (got %u)", nr);
    CK(fb[recs[7].off + 4] == A_AUDIT_ANCHOR, "record 8 is the anchor");
    CK(recs[7].tl == 6, "anchor text len (got %u)", recs[7].tl);
    CK(recs[8].tl == A_AUDIT_TEXT_MAX, "text truncated to %u (got %u)",
       A_AUDIT_TEXT_MAX, recs[8].tl);
    CK(fb[recs[8].off + 4] == A_AUDIT_DENIAL, "truncated record's class");
    CK(fb[recs[8].off + 40] == 'T', "text byte 0 preserved");
    CK(fb[recs[8].off + 40 + 127] == 'z', "text byte 127 preserved");
    free(fb);
    u64 n = 0, an = 0, bad = 0;
    u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK, "verify after appends");
    CK(n == 9, "verify counts 9 (got %llu)", (unsigned long long)n);
    CK(an == 1, "one anchor");
    CK(a_audit_total(a) == n, "watermark == walked records");
    a_audit_close(a);
    rm_rf(TDIR);
    SEC("audit: append classes, bounds, text truncation, verify");
}

/* ---- 3. determinism ------------------------------------------------------- */

static int s_determinism(void){
    u8 ha[32], hb[32];
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    stream_fill(a, 0, 40, A_AUDIT_DENIAL);
    a_audit_head(a, ha);
    a_audit_close(a);
    /* same stream, fresh store: identical head */
    rm_rf(TDIR);
    a = a_audit_open(TDIR);
    stream_fill(a, 0, 40, A_AUDIT_DENIAL);
    a_audit_head(a, hb);
    a_audit_close(a);
    CK(memcmp(ha, hb, 32) == 0, "identical streams -> identical heads");
    /* same stream, split across two opens: identical head (the seq%
     * cadence makes anchors process-independent) */
    rm_rf(TDIR);
    a = a_audit_open(TDIR);
    stream_fill(a, 0, 17, A_AUDIT_DENIAL);
    a_audit_close(a);
    a = a_audit_open(TDIR);
    stream_fill(a, 17, 40, A_AUDIT_DENIAL);
    a_audit_head(a, hb);
    a_audit_close(a);
    CK(memcmp(ha, hb, 32) == 0, "split streams -> identical heads");
    /* a different stream diverges */
    rm_rf(TDIR);
    a = a_audit_open(TDIR);
    stream_fill(a, 0, 39, A_AUDIT_DENIAL);
    a_audit_head(a, hb);
    a_audit_close(a);
    CK(memcmp(ha, hb, 32) != 0, "different streams diverge");
    /* reopen continuity: cursor + watermark survive the close */
    rm_rf(TDIR);
    a = a_audit_open(TDIR);
    stream_fill(a, 0, 10, A_AUDIT_AUTH_FAIL);
    a_audit_head(a, ha);
    a_audit_close(a);
    a = a_audit_open(TDIR);
    a_audit_head(a, hb);
    CK(memcmp(ha, hb, 32) == 0, "reopen keeps the cursor");
    CK(a_audit_total(a) == 10, "watermark survives reopen");
    u64 n = 0, an = 0, bad = 0;
    CK(a_audit_verify(a, &n, hb, &an, &bad) == A_OK && n == 10, "reopen verify");
    stream_fill(a, 10, 20, A_AUDIT_AUTH_FAIL);
    CK(a_audit_verify(a, &n, hb, &an, &bad) == A_OK && n == 20,
       "post-reopen verify");
    a_audit_close(a);
    rm_rf(TDIR);
    SEC("audit: determinism, stream-split invariance, reopen continuity");
}

/* ---- 4. the anchor cadence + audit-of-the-auditor -------------------------- */

static int s_anchor(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    u8 pre[32];
    stream_fill(a, 0, 5, A_AUDIT_DDL);
    a_audit_head(a, pre);
    CK(a_audit_digest_anchor(a) == A_OK, "explicit anchor");
    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "segment readable");
    RecOff recs[32]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 32, &nr) == A_OK, "map");
    CK(nr == 6, "5 events + anchor (got %u)", nr);
    CK(fb[recs[5].off + 4] == A_AUDIT_ANCHOR, "anchor class");
    CK(recs[5].tl == 64, "anchor text is 64 hex (got %u)", recs[5].tl);
    char hex[65];
    memcpy(hex, fb + recs[5].off + 40, 64);
    hex[64] = 0;
    CK(hexcmp(pre, hex), "anchor text == hex of the pre-anchor head");
    free(fb);
    CK(a_audit_anchors(a) == 1, "one anchor so far");
    /* the periodic cadence: the anchor lands at seq 256 (the append that
     * leaves next_seq == 256 is event seq 255); 5 events + 1 anchor so
     * far, so 250 more events land seqs 7..256 — exactly one fires */
    stream_fill(a, 5, 255, A_AUDIT_DDL);
    CK(a_audit_anchors(a) == 2, "periodic anchor fired (got %llu)",
       (unsigned long long)a_audit_anchors(a));
    u64 n = 0, bad = 0, an = 0;
    u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK, "verify with cadence");
    CK(n == 257, "257 records: 255 events + 2 anchors (got %llu)",
       (unsigned long long)n);
    CK(an == 2, "verify counts 2 anchors");
    /* the seal-anchor law: a rollover appends an anchor before it rolls */
    setenv("ALECTO_AUDIT_SEG_MAX", "8", 1);
    u64 a0 = a_audit_anchors(a);
    for (u64 i = 0; i < 20; i++){
        snprintf(hex, sizeof hex, "seal-%llu", (unsigned long long)i);
        (void)a_audit_event(a, A_AUDIT_DENIAL, i, 1, 2000 + i, hex);
    }
    CK(a_audit_anchors(a) > a0, "rollover seals appended anchors");
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK,
       "verify across the sealed rollovers");
    unsetenv("ALECTO_AUDIT_SEG_MAX");
    a_audit_close(a);
    rm_rf(TDIR);
    SEC("audit: anchor content, cadence, seal-on-rollover, chain covers itself");
}

/* ---- 5. THE TAMPER SWEEP ---------------------------------------------------- */

static int s_tamper(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    char txt[40];
    u32 ok = 0;
    for (u64 i = 0; i < 12; i++){
        snprintf(txt, sizeof txt, "row-%llu", (unsigned long long)i);
        if (a_audit_event(a, (u32)(i % 5) + 1, i * 11, i * 7 + 1,
                          5000 + i, txt) == A_OK) ok++;
    }
    CK(ok == 12, "12 rows appended (ok=%u)", ok);
    a_audit_close(a);

    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "slurp");
    RecOff recs[16]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 16, &nr) == A_OK && nr == 12,
       "12 records on disk");

    static const char* names[] = {
        "class", "tlen", "actor", "tenant", "ts", "seq",
        "text0", "textmid", "hash0", "hash8", "hash16", "hash31",
    };
    u32 detected = 0, firstbad_checked = 0, restored_ok = 0;
    for (u32 r = 0; r < nr; r++){
        u32 base = recs[r].off;
        u32 tmid = base + 40 + (recs[r].tl ? recs[r].tl / 2 : 0);
        u32 pos[12];
        pos[0]  = base + 4;                 /* class               */
        pos[1]  = base + 7;                 /* text_len high byte  */
        pos[2]  = base + 8;                 /* actor byte 0        */
        pos[3]  = base + 16;                /* tenant byte 0       */
        pos[4]  = base + 24;                /* ts byte 0           */
        pos[5]  = base + 32;                /* seq byte 0          */
        pos[6]  = base + 40;                /* text byte 0         */
        pos[7]  = tmid;                     /* text middle         */
        pos[8]  = base + 40 + recs[r].tl;   /* stored hash byte 0  */
        pos[9]  = base + 40 + recs[r].tl + 8;
        pos[10] = base + 40 + recs[r].tl + 16;
        pos[11] = base + 40 + recs[r].tl + 31;
        for (u32 f = 0; f < 12; f++){
            fb[pos[f]] ^= 0x01;
            CK(fspit(SEG0, fb, fn) == A_OK, "write tampered");
            u64 n = 0, an = 0, bad = 0;
            u8 hv[32];
            AAudit* t = a_audit_open(TDIR);
            int saw = 0;
            if (!t){
                saw = 1;      /* structurally broken: the open refuses */
            } else {
                if (a_audit_verify(t, &n, hv, &an, &bad) == A_ERR_CORRUPT){
                    saw = 1;
                    if (bad == r + 1){
                        firstbad_checked++;
                        g_pass++;
                    } else {
                        printf("FAIL first_bad %llu != %u on rec %u %s\n",
                               (unsigned long long)bad, r + 1, r, names[f]);
                        g_fail++;
                    }
                }
                a_audit_close(t);
            }
            CK(saw, "tamper detected: rec %u field %s (r=%u)", r, names[f], r);
            detected++;
            fb[pos[f]] ^= 0x01;
            CK(fspit(SEG0, fb, fn) == A_OK, "restore write");
            t = a_audit_open(TDIR);
            CK(t != NULL, "restore reopens: rec %u %s", r, names[f]);
            if (t){
                CK(a_audit_verify(t, &n, hv, &an, &bad) == A_OK,
                   "restore re-verifies: rec %u %s", r, names[f]);
                a_audit_close(t);
                restored_ok++;
            }
        }
    }
    CK(detected == nr * 12, "tamper count %u", detected);
    CK(firstbad_checked >= 7 * (u32)nr,
       "first_bad named the row on every verifiable field (%u)",
       firstbad_checked);
    CK(restored_ok == nr * 12, "restore count %u", restored_ok);
    free(fb);
    rm_rf(TDIR);
    SEC("audit: the tamper sweep — every row, every field, chain verify");
}

/* ---- 6. structural attacks -------------------------------------------------- */

static int s_structure(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    char txt[32];
    u32 ok = 0;
    for (u64 i = 0; i < 8; i++){
        snprintf(txt, sizeof txt, "s-%llu", (unsigned long long)i);
        if (a_audit_event(a, A_AUDIT_DDL, i, 1, 100 + i, txt) == A_OK) ok++;
    }
    CK(ok == 8, "8 rows (ok=%u)", ok);
    a_audit_close(a);
    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "slurp");
    RecOff recs[16]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 16, &nr) == A_OK && nr == 8, "8 records");
    /* all texts same length -> equal record lengths: a clean swap */
    CK(recs[1].len == recs[6].len, "equal-length records for the swap");

    /* (a) middle-record deletion: the seq gap fails the walk — the open
     * itself may refuse (fail-closed on structural damage) or the
     * verify catches it; both are detection, and when the verify runs
     * it must name the gap */
    u32 cut = recs[3].off, cutlen = recs[3].len;
    u8* nb = (u8*)malloc(fn - cutlen);
    CK(nb != NULL, "alloc");
    memcpy(nb, fb, cut);
    memcpy(nb + cut, fb + cut + cutlen, fn - cut - cutlen);
    CK(fspit(SEG0, nb, fn - cutlen) == A_OK, "write deleted");
    u64 n = 0, an = 0, bad = 0; u8 hv[32];
    AAudit* t = a_audit_open(TDIR);
    if (t){
        CK(a_audit_verify(t, &n, hv, &an, &bad) == A_ERR_CORRUPT,
           "middle deletion detected");
        CK(bad == 4, "first_bad at the gap (got %llu)",
           (unsigned long long)bad);
        a_audit_close(t);
    } else {
        g_pass++;   /* the open refused the gap: fail-closed detection */
    }

    /* (b) reorder: swap records 1 and 6 (equal lengths) */
    u8* rb = (u8*)malloc(fn);
    CK(rb != NULL, "alloc swap");
    memcpy(rb, fb, fn);
    u32 o1 = recs[1].off, o6 = recs[6].off, L = recs[1].len;
    for (u32 i = 0; i < L; i++){
        rb[o1 + i] = fb[o6 + i];
        rb[o6 + i] = fb[o1 + i];
    }
    CK(fspit(SEG0, rb, fn) == A_OK, "write reordered");
    t = a_audit_open(TDIR);
    CK(t == NULL || a_audit_verify(t, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "reorder detected");
    if (t) a_audit_close(t);
    free(rb);

    /* (c) duplicate insertion: repeat record 2 in place */
    u32 dl = recs[2].len;
    u8* db = (u8*)malloc(fn + dl);
    CK(db != NULL, "alloc dup");
    memcpy(db, fb, recs[2].off + dl);
    memcpy(db + recs[2].off + dl, fb + recs[2].off, dl);
    memcpy(db + recs[2].off + 2 * dl, fb + recs[2].off + dl,
           fn - recs[2].off - dl);
    CK(fspit(SEG0, db, fn + dl) == A_OK, "write duplicated");
    t = a_audit_open(TDIR);
    CK(t == NULL || a_audit_verify(t, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "duplicate insert detected");
    if (t) a_audit_close(t);
    free(nb); free(db);

    /* (d) segment header damage: magic, version, link. The file is
     * restored to the pristine slurp first ((b)/(c) left damage on
     * disk). */
    CK(fspit(SEG0, fb, fn) == A_OK, "restore pristine for the header cases");
    u8* hb = (u8*)malloc(fn);
    CK(hb != NULL, "alloc hdr");
    memcpy(hb, fb, fn);
    hb[0] = 'X';
    CK(fspit(SEG0, hb, fn) == A_OK, "write bad magic");
    CK(a_audit_open(TDIR) == NULL, "bad magic: open refuses");
    memcpy(hb, fb, fn);
    hb[5] = 9;                              /* version 0x0009 */
    CK(fspit(SEG0, hb, fn) == A_OK, "write bad version");
    CK(a_audit_open(TDIR) == NULL, "bad version: open refuses");
    memcpy(hb, fb, fn);
    hb[40] ^= 1;                            /* link byte damage */
    CK(fspit(SEG0, hb, fn) == A_OK, "write bad link");
    /* trust-mode open takes the root as given (the resume contract), but
     * VERIFY enforces the law: segment 0's link IS the genesis, and a
     * flipped byte there is structural damage */
    t = a_audit_open(TDIR);
    CK(t != NULL, "damaged seg-0 link: trust-mode open takes it as given");
    u8 hbad[32];
    a_audit_head(t, hbad);
    CK(a_audit_verify(t, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "seg-0 link must equal the genesis — verify enforces it");
    CK(bad == 1, "first_bad names the damaged root");
    a_audit_close(t);
    CK(fspit(SEG0, fb, fn) == A_OK, "restore header");
    t = a_audit_open(TDIR);
    CK(t != NULL, "restored header reopens");
    CK(a_audit_verify(t, &n, hv, &an, &bad) == A_OK, "restored header verifies");
    a_audit_close(t);
    free(hb);
    free(fb);
    rm_rf(TDIR);
    SEC("audit: deletion, reorder, duplication, header damage detected");
}

/* ---- 7. truncation ------------------------------------------------------------ */

static int s_truncate(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    char txt[32];
    u32 ok = 0;
    for (u64 i = 0; i < 10; i++){
        snprintf(txt, sizeof txt, "t-%llu", (unsigned long long)i);
        if (a_audit_event(a, A_AUDIT_DENIAL, i, i, 200 + i, txt) == A_OK) ok++;
    }
    CK(ok == 10, "10 rows (ok=%u)", ok);
    u8 head_full[32];
    a_audit_head(a, head_full);

    /* (a) torn-tail damage under a LIVE store: the auditor's fresh walk
     * must refuse the dead space */
    u8 torn[16] = { 100, 0, 0, 0, 1, 2, 3 };    /* claims 100, gives 3 */
    FILE* f = fopen(SEG0, "ab");
    CK(f != NULL && fwrite(torn, 1, 7, f) == 7, "append torn tail");
    fclose(f);
    u64 n = 0, an = 0, bad = 0; u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "torn tail under the live store: verify fails");
    a_audit_close(a);

    /* (b) the append-only resume: reopen truncates the tail; appends
     * chain from the last whole record; verify is clean */
    a = a_audit_open(TDIR);
    CK(a != NULL, "reopen with torn tail");
    CK(a_audit_total(a) == 10, "torn tail dropped at reopen (total %llu)",
       (unsigned long long)a_audit_total(a));
    CK(a_audit_event(a, A_AUDIT_DENIAL, 99, 1, 999, "post-crash") == A_OK,
       "append after resume");
    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "slurp 2");
    RecOff recs[16]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 16, &nr) == A_OK && nr == 11,
       "11 whole records, no dead space");
    free(fb);
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK && n == 11,
       "resumed chain verifies");
    a_audit_close(a);

    /* (c) record-boundary truncation: the walk itself stays clean —
     * DETECTION is against the externally recorded anchor (the honest
     * boundary the plan row names; sys.audit_digest is that copy) */
    rm_rf(TDIR);
    a = a_audit_open(TDIR);
    ok = 0;
    for (u64 i = 0; i < 10; i++){
        snprintf(txt, sizeof txt, "u-%llu", (unsigned long long)i);
        if (a_audit_event(a, A_AUDIT_DDL, i, 2, 300 + i, txt) == A_OK) ok++;
    }
    CK(ok == 10, "10 rows again (ok=%u)", ok);
    a_audit_head(a, head_full);
    u64 total_full = a_audit_total(a);
    a_audit_close(a);
    fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "slurp 3");
    RecOff r2[16]; u32 nr2 = 0;
    CK(record_map(fb, fn, r2, 16, &nr2) == A_OK && nr2 == 10, "10 records");
    CK(fspit(SEG0, fb, r2[7].off) == A_OK, "truncate at boundary (7 left)");
    free(fb);
    a = a_audit_open(TDIR);
    CK(a != NULL, "open truncated");
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK,
       "boundary truncation: walk clean (the anchor is the detector)");
    CK(a_audit_total(a) == 7, "walk sees 7 (got %llu)",
       (unsigned long long)a_audit_total(a));
    CK(a_audit_total(a) != total_full,
       "truncation detected against the external anchor");
    a_audit_close(a);
    rm_rf(TDIR);
    SEC("audit: torn-tail resume, live-store damage, the anchor boundary");
}

/* ---- 8. segments + retention --------------------------------------------------- */

static int s_segments(void){
    rm_rf(TDIR);
    setenv("ALECTO_AUDIT_SEG_MAX", "64", 1);
    AAudit* a = a_audit_open(TDIR);
    CK(a != NULL, "open with seg_max=64");
    char txt[32];
    u32 ok = 0;
    for (u64 i = 0; i < 130; i++){
        snprintf(txt, sizeof txt, "g-%llu", (unsigned long long)i);
        if (a_audit_event(a, A_AUDIT_AUTH_LOGIN, i, 9, 7000 + i, txt) == A_OK)
            ok++;
    }
    CK(ok == 130, "130 events across segments (ok=%u)", ok);
    u64 n = 0, an = 0, bad = 0; u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK, "cross-segment verify");
    CK(a_audit_total(a) == n, "watermark == walked records");
    u64 mn = 0, mx = 0, nseg = seg_minmax(TDIR, &mn, &mx);
    CK(nseg >= 2 && mn == 0, "rolled to %u segments", (unsigned)nseg);
    CK(n > 130, "seal anchors counted in the walk (n=%llu)",
       (unsigned long long)n);
    CK(bad == 0, "clean walk");
    a_audit_close(a);

    /* segment-header link damage on a middle segment */
    CK(mx >= 2, "at least 3 segments for the middle-damage leg");
    char path[300];
    snprintf(path, sizeof path, "%s/audit-%05llu.log", TDIR,
             (unsigned long long)(mx - 1));
    u32 fn = 0;
    u8* fb = fslurp(path, &fn);
    CK(fb != NULL, "slurp mid seg");
    fb[30] ^= 1;                      /* inside the link field */
    CK(fspit(path, fb, fn) == A_OK, "write damaged link");
    free(fb);
    a = a_audit_open(TDIR);
    CK(a != NULL, "open survives middle-segment link damage (trust mode)");
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "segment link damage detected");
    a_audit_close(a);
    /* a missing middle segment (the hole) */
    CK(unlink(path) == 0, "unlink middle segment");
    a = a_audit_open(TDIR);
    CK(a == NULL || a_audit_verify(a, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "missing segment detected (hole)");
    if (a) a_audit_close(a);
    unsetenv("ALECTO_AUDIT_SEG_MAX");
    rm_rf(TDIR);

    /* retention: keep 2 sealed segments; verify trusts the oldest
     * retained as the walk root (the documented boundary) */
    setenv("ALECTO_AUDIT_SEG_MAX", "64", 1);
    setenv("ALECTO_AUDIT_RETAIN_SEGS", "2", 1);
    a = a_audit_open(TDIR);
    CK(a != NULL, "open retention store");
    ok = 0;
    for (u64 i = 0; i < 300; i++){
        snprintf(txt, sizeof txt, "r-%llu", (unsigned long long)i);
        if (a_audit_event(a, A_AUDIT_DENIAL, i, 4, 9000 + i, txt) == A_OK)
            ok++;
    }
    CK(ok == 300, "300 retention events (ok=%u)", ok);
    nseg = seg_minmax(TDIR, &mn, &mx);
    CK(nseg == 2, "retention kept 2 segments (got %u)", (unsigned)nseg);
    CK(mx - mn == 1, "contiguous retained window");
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK,
       "retention verify (trust root = oldest retained)");
    CK(n > 0 && a_audit_total(a) > n,
       "watermark counts the trimmed history too");
    a_audit_close(a);
    unsetenv("ALECTO_AUDIT_SEG_MAX");
    unsetenv("ALECTO_AUDIT_RETAIN_SEGS");
    rm_rf(TDIR);
    SEC("audit: rollover, link damage, holes, retention trim");
}

/* ---- 9. fail-stop ------------------------------------------------------------- */

static int s_failstop(void){
    rm_rf(TDIR);
    AAudit* a = a_audit_open(TDIR);
    CK(a_audit_event(a, A_AUDIT_DDL, 1, 1, 1, "a") == A_OK, "ev1");
    CK(a_audit_event(a, A_AUDIT_DDL, 2, 1, 2, "b") == A_OK, "ev2");
    a_audit_close(a);
    u32 fn = 0;
    u8* fb = fslurp(SEG0, &fn);
    CK(fb != NULL, "slurp");
    RecOff recs[8]; u32 nr = 0;
    CK(record_map(fb, fn, recs, 8, &nr) == A_OK && nr == 2, "2 records");
    fb[recs[0].off + 40] ^= 1;             /* damage row 1's text */
    CK(fspit(SEG0, fb, fn) == A_OK, "write damage");
    a = a_audit_open(TDIR);
    CK(a != NULL, "trust-mode open over the damage");
    u64 n = 0, an = 0, bad = 0; u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_ERR_CORRUPT,
       "damage detected");
    CK(bad == 1, "first_bad 1");
    /* fail-stop: the known-broken chain refuses to grow */
    CK(a_audit_event(a, A_AUDIT_DDL, 3, 1, 3, "c") == A_ERR_TOOBIG,
       "append refused (fail-stop)");
    CK(a_audit_total(a) == 2, "no growth");
    /* recovery is explicit: a clean re-verify clears the flag */
    fb[recs[0].off + 40] ^= 1;
    CK(fspit(SEG0, fb, fn) == A_OK, "restore");
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK, "re-verify clean");
    CK(a_audit_event(a, A_AUDIT_DDL, 3, 1, 3, "c") == A_OK,
       "append resumes after the clean verify");
    CK(a_audit_total(a) == 3, "growth resumed");
    a_audit_close(a);
    free(fb);
    rm_rf(TDIR);
    SEC("audit: fail-stop on the broken chain, explicit recovery");
}

/* ---- 10. the default-store seam -------------------------------------------------- */

static int s_default(void){
    rm_rf(TDIR);
    CK(a_audit_default() == NULL, "no default yet");
    a_audit_event_default(A_AUDIT_DDL, 1, 1, 1, "orphan");   /* no-op */
    AAudit* a = a_audit_open(TDIR);
    a_audit_set_default(a);
    CK(a_audit_default() == a, "default installed");
    a_audit_event_default(A_AUDIT_AUTH_FAIL, 0, 0, 42, "peer=1.2.3.4");
    a_audit_event_default(A_AUDIT_DENIAL, 5, 5, 43, "origin=x");
    CK(a_audit_total(a) == 2, "two events via the seam");
    a_audit_event_default(99, 0, 0, 44, "bad class");        /* refused */
    CK(a_audit_total(a) == 2, "bad class still refused via the seam");
    u64 n = 0, an = 0, bad = 0; u8 hv[32];
    CK(a_audit_verify(a, &n, hv, &an, &bad) == A_OK && n == 2, "seam verify");
    a_audit_close(a);
    CK(a_audit_default() == NULL, "close detaches the default");
    a_audit_event_default(A_AUDIT_DDL, 1, 1, 9, "post-close");  /* no-op */
    rm_rf(TDIR);
    SEC("audit: the default-store seam, detach-on-close, no-op safety");
}

/* ---- 11. the knobs ------------------------------------------------------------------ */

static int s_knobs(void){
    unsetenv("ALECTO_AUDIT_SEG_MAX");
    CK(a_audit_seg_max() == 1024, "default seg_max");
    setenv("ALECTO_AUDIT_SEG_MAX", "10", 1);
    CK(a_audit_seg_max() == 64, "floor 64");
    setenv("ALECTO_AUDIT_SEG_MAX", "99999999", 1);
    CK(a_audit_seg_max() == (1u << 20), "ceiling 1M");
    unsetenv("ALECTO_AUDIT_SEG_MAX");
    unsetenv("ALECTO_AUDIT_RETAIN_SEGS");
    CK(a_audit_retain_segs() == 0, "default retain: keep all");
    setenv("ALECTO_AUDIT_RETAIN_SEGS", "3", 1);
    CK(a_audit_retain_segs() == 3, "retain parsed");
    unsetenv("ALECTO_AUDIT_RETAIN_SEGS");
    SEC("audit: the retention knobs' parsing and clamps");
}

/* ---- main ----------------------------------------------------------------------------- */

int main(int argc, char** argv){
    if (argc > 1) g_seed = strtoull(argv[1], NULL, 0) | 1;
    setvbuf(stdout, NULL, _IONBF, 0);
    printf("test_audit: seed=%llu (w-sec item 70: hash-chained audit)\n",
           (unsigned long long)g_seed);

    if (s_open() == 0)         printf("ok  section 1: open/genesis\n");
    if (s_append() == 0)       printf("ok  section 2: append/verify\n");
    if (s_determinism() == 0)  printf("ok  section 3: determinism\n");
    if (s_anchor() == 0)       printf("ok  section 4: anchor law\n");
    if (s_tamper() == 0)       printf("ok  section 5: tamper sweep\n");
    if (s_structure() == 0)    printf("ok  section 6: structure\n");
    if (s_truncate() == 0)     printf("ok  section 7: truncation\n");
    if (s_segments() == 0)     printf("ok  section 8: segments/retention\n");
    if (s_failstop() == 0)     printf("ok  section 9: fail-stop\n");
    if (s_default() == 0)      printf("ok  section 10: default seam\n");
    if (s_knobs() == 0)        printf("ok  section 11: knobs\n");

    printf("test_audit: %u/%u passed\n", g_pass, g_pass + g_fail);
    return g_fail ? 1 : 0;
}
