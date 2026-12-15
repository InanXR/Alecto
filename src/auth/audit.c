/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto w-sec item 70: the hash-chained audit store (include/audit.h is
 * the frozen contract; the header carries the full semantics).
 *
 * SINGLE-THREAD LAW: the store follows the cooperative single-threaded
 * serving law (pgwire.c's g_pg_copy_req precedent, the error slot's
 * precedent). No locks on purpose. The default-store seam is the
 * process-global shape landed call sites emit through.
 *
 * SEGMENT WALK. a_audit_open resumes the newest segment: every whole
 * record's stored hash becomes the chain cursor (trust mode — verify is
 * explicit, open never verifies), and a torn tail (a record whose
 * rec_len overruns EOF — the process died mid-append) is dropped. That
 * is the append-only resume contract: the chain continues from the last
 * byte the previous process provably finished. a_audit_verify re-walks
 * every retained segment from the oldest one still on disk, recomputing
 * each h_i and checking the global sequence counter and each segment
 * header's link. With retention active the oldest retained segment is
 * the walk's trust root (its link cannot be checked — its predecessor
 * is gone by policy); the doc block in the header states the boundary.
 *
 * DETERMINISM. The chain is a pure function of the event stream and the
 * knobs: fixed-field canonical encoding, caller-supplied clocks, and a
 * seq%-cadenced anchor schedule (never wall-clock). Identical streams
 * produce identical heads — the test's replay-law leg. */
#include "audit.h"
#include "crypto.h"      /* a_sha256_* */

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* ---- segment format ------------------------------------------------------
 * header (56 bytes): "ALAD" | u16 ver=1 | u16 rsvd | u64 seg_index |
 *                    u64 base_seq | u8 link[32]
 * record: u32 rec_len | u8 class | u8 rsvd | u16 text_len | u64 actor |
 *         u64 tenant | u64 ts_us | u64 seq | text[text_len] | u8 h[32]
 * rec_len = 72 + text_len (the u32 len field + 36 canonical bytes +
 * text + the 32-byte stored hash). Canonical hash input = class..text;
 * h_i = SHA-256(h_(i-1) || canonical_i); h_0 = the genesis constant. */

#define AUD_SEG_HDR       56u
#define AUD_SEG_NAME      "audit-%05llu.log"
#define AUD_GENESIS_TEXT  "alecto-audit-genesis-v1"
#define AUD_ANCHOR_EVERY  256u   /* periodic anchor cadence, in seq units */

struct AAudit {
    char   dir[256];
    FILE*  f;                 /* the live segment, append mode          */
    u64    seg;               /* current segment index                   */
    u64    next_seq;          /* the next entry's sequence number        */
    u64    n_seg_entries;     /* entries appended to the live segment    */
    u64    entries;           /* appends this process                    */
    u64    anchors;           /* anchor appends this process             */
    u64    last_ts;           /* anchor stamps ride the monotonic max    */
    int    broken;            /* set by a failed verify: fail-stop       */
    u8     h[32];             /* the chain cursor (last stored hash)      */
};

static AAudit* g_audit;                    /* the default-store seam */

/* the knobs, read live (the audit-knobs law classifies both) */
u64 a_audit_seg_max(void){
    const char* v = getenv("ALECTO_AUDIT_SEG_MAX");
    u64 x = (v && v[0]) ? strtoull(v, NULL, 10) : 1024;
    if (x < 64) x = 64;
    if (x > (1u << 20)) x = 1u << 20;
    return x;
}
u64 a_audit_retain_segs(void){
    const char* v = getenv("ALECTO_AUDIT_RETAIN_SEGS");
    return (v && v[0]) ? strtoull(v, NULL, 10) : 0;   /* 0 = keep all */
}

static void genesis(u8 out[32]){
    a_sha256(AUD_GENESIS_TEXT, strlen(AUD_GENESIS_TEXT), out);
}

static void put_le64(u8* p, u64 v){
    for (u32 i = 0; i < 8; i++) p[i] = (u8)(v >> (8 * i));
}
static void put_le32(u8* p, u32 v){
    p[0] = (u8)v; p[1] = (u8)(v >> 8);
    p[2] = (u8)(v >> 16); p[3] = (u8)(v >> 24);
}
static u64 get_le64(const u8* p){
    u64 v = 0;
    for (u32 i = 0; i < 8; i++) v |= (u64)p[i] << (8 * i);
    return v;
}
static u32 get_le32(const u8* p){
    return (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) |
           ((u32)p[3] << 24);
}

/* streaming SHA-256(prev || canonical): a_sha256 is one-shot, so build
 * the bounded concat (32 + 36 + 128 bytes) in a scratch buffer */
static void chain_step(const u8 prev[32], const u8* canon, u32 clen,
                       u8 out[32]){
    u8 buf[32 + 36 + 128];
    memcpy(buf, prev, 32);
    memcpy(buf + 32, canon, clen);
    a_sha256(buf, 32u + clen, out);
}

/* ---- segment discovery --------------------------------------------------- */

static int seg_scan(const char* dir, u64* max_out, u64* min_out,
                    u64* count_out){
    *max_out = 0; *min_out = A_U64_MAX; *count_out = 0;
    DIR* d = opendir(dir);
    if (!d) return A_ERR_IO;
    struct dirent* e;
    while ((e = readdir(d)) != NULL){
        unsigned long long idx; int ns = 0;
        if (sscanf(e->d_name, "audit-%llu.log%n", &idx, &ns) != 1 ||
            ns != (int)strlen(e->d_name))
            continue;
        (*count_out)++;
        if (idx > *max_out) *max_out = idx;
        if (idx < *min_out) *min_out = idx;
    }
    closedir(d);
    return A_OK;
}

static void seg_path(const char* dir, u64 idx, char* out, u32 cap){
    snprintf(out, cap, "%s/" AUD_SEG_NAME, dir,
             (unsigned long long)idx);
}

static int seg_hdr(FILE* f, u64* idx_out, u64* base_out, u8 link[32]){
    u8 h[AUD_SEG_HDR];
    if (fseek(f, 0, SEEK_SET) != 0 ||
        fread(h, 1, AUD_SEG_HDR, f) != AUD_SEG_HDR ||
        memcmp(h, "ALAD", 4) != 0 || get_le32(h + 4) != 1u)
        return A_ERR_CORRUPT;
    if (idx_out)  *idx_out  = get_le64(h + 8);
    if (base_out) *base_out = get_le64(h + 16);
    if (link)     memcpy(link, h + 24, 32);
    return A_OK;
}

/* trust-mode walk of one open segment (records only, header consumed by
 * the caller): cursor := each record's stored hash; seq must stay
 * contiguous. Returns A_OK (EOF or torn tail dropped), A_ERR_CORRUPT
 * (structural damage inside a whole record). *consumed_out receives the
 * byte offset of the last whole record's end — the caller truncates a
 * torn tail to it (the append-only resume contract). */
static int seg_walk_trust(FILE* f, u64* seq_io, u8 h_io[32], u64* n_io,
                         u64* consumed_out){
    u8 rec[72 + 128];
    u64 n = 0, consumed = 0;
    for (;;){
        u8 lenb[4];
        size_t r = fread(lenb, 1, 4, f);
        if (r < 4) break;                        /* EOF or torn tail */
        u32 rl = get_le32(lenb);
        if (rl < 72 || rl > sizeof rec) break;    /* torn tail */
        if (fread(rec, 1, rl - 4, f) != rl - 4) break;   /* torn tail */
        u32 tl = (u32)rec[2] | ((u32)rec[3] << 8);
        if (rec[0] == 0 || rec[0] > A_AUDIT_CLASS_MAX ||
            36u + tl + 32u != rl - 4u)
            return A_ERR_CORRUPT;
        if (get_le64(rec + 28) != *seq_io) return A_ERR_CORRUPT;
        memcpy(h_io, rec + 36u + tl, 32);
        (*seq_io)++;
        consumed += rl;
        n++;
    }
    *n_io = n;
    if (consumed_out) *consumed_out = consumed;
    return A_OK;
}

/* ---- open/close ------------------------------------------------------------ */

AAudit* a_audit_open(const char* dir){
    if (!dir || !dir[0]) return NULL;
    AAudit* s = (AAudit*)calloc(1, sizeof *s);
    if (!s) return NULL;
    snprintf(s->dir, sizeof s->dir, "%s", dir);
    mkdir(dir, 0750);                       /* EEXIST is fine */

    u64 max_seg = 0, min_seg = 0, n_segs = 0;
    if (seg_scan(dir, &max_seg, &min_seg, &n_segs) != A_OK){
        free(s); return NULL;
    }
    s->seg = max_seg;

    char path[300];
    seg_path(dir, s->seg, path, sizeof path);
    FILE* f = fopen(path, "r+b");      /* r+b: the torn-tail truncation */
    if (!f){
        /* a fresh store: genesis cursor; segment 0 links the genesis */
        genesis(s->h);
        s->next_seq = 1;
        FILE* nf = fopen(path, "wb");
        if (!nf){ free(s); return NULL; }
        u8 hdr[AUD_SEG_HDR];
        memset(hdr, 0, sizeof hdr);
        memcpy(hdr, "ALAD", 4);
        put_le32(hdr + 4, 1);                /* u16 ver=1 | u16 rsvd=0 */
        put_le64(hdr + 8, 0);                /* segment index 0 */
        put_le64(hdr + 16, 1);               /* base seq */
        memcpy(hdr + 24, s->h, 32);          /* link = genesis */
        if (fwrite(hdr, 1, AUD_SEG_HDR, nf) != AUD_SEG_HDR ||
            fflush(nf) != 0){
            fclose(nf); free(s); return NULL;
        }
        fclose(nf);
        s->f = fopen(path, "ab");
        if (!s->f){ free(s); return NULL; }
        return s;
    }
    /* resume: header gives the link (the sealed head of the segment
     * before this one); trust-walk to the last whole record; a torn
     * tail is TRUNCATED away (the append-only resume contract — new
     * appends must chain from the last byte the previous process
     * provably finished, and verify must not walk into dead space).
     * The handle opens r+b: the truncation needs a writable fd. */
    u64 base = 0;
    u8 link[32];
    if (seg_hdr(f, NULL, &base, link) != A_OK){
        fclose(f); free(s); return NULL;
    }
    memcpy(s->h, link, 32);
    u64 seq = base;
    u64 n = 0, consumed = 0;
    int rc = seg_walk_trust(f, &seq, s->h, &n, &consumed);
    if (rc == A_OK){
        long fsize = ftell(f);
        if (fsize > (long)(AUD_SEG_HDR + consumed)){
            if (ftruncate(fileno(f), (off_t)(AUD_SEG_HDR + consumed)) != 0)
                rc = A_ERR_IO;
        }
    }
    fclose(f);
    if (rc != A_OK){ free(s); return NULL; }
    s->next_seq = seq;
    s->n_seg_entries = n;
    s->f = fopen(path, "ab");
    if (!s->f){ free(s); return NULL; }
    return s;
}

void a_audit_close(AAudit* s){
    if (!s) return;
    if (s->f) fclose(s->f);
    if (g_audit == s) g_audit = NULL;
    free(s);
}

void a_audit_set_default(AAudit* s){ g_audit = s; }
AAudit* a_audit_default(void){ return g_audit; }

/* ---- append ---------------------------------------------------------------- */

/* retention: past the cap, only the newest `cap` segments stay */
static void retain_trim(const AAudit* s){
    u64 cap = a_audit_retain_segs();
    if (!cap || s->seg < cap) return;
    u64 oldest_keep = s->seg - cap + 1;
    for (u64 i = 0; i < oldest_keep; i++){
        char p[300];
        seg_path(s->dir, i, p, sizeof p);
        (void)unlink(p);          /* gone already: fine, a hole stops verify */
    }
}

static int rollover(AAudit* s, u64 base_seq){
    if (s->f) fclose(s->f);
    s->seg++;
    s->n_seg_entries = 0;
    char path[300];
    seg_path(s->dir, s->seg, path, sizeof path);
    FILE* nf = fopen(path, "wb");
    if (!nf) return A_ERR_IO;
    u8 hdr[AUD_SEG_HDR];
    memset(hdr, 0, sizeof hdr);
    memcpy(hdr, "ALAD", 4);
    put_le32(hdr + 4, 1);
    put_le64(hdr + 8, s->seg);
    put_le64(hdr + 16, base_seq);
    memcpy(hdr + 24, s->h, 32);              /* link = the sealed head */
    if (fwrite(hdr, 1, AUD_SEG_HDR, nf) != AUD_SEG_HDR || fflush(nf) != 0){
        fclose(nf); return A_ERR_IO;
    }
    fclose(nf);
    s->f = fopen(path, "ab");
    if (!s->f) return A_ERR_IO;
    retain_trim(s);
    return A_OK;
}

/* the raw append: no cadence logic, no knobs — one record, one hash */
static int raw_append(AAudit* s, u32 class_, u64 actor, u64 tenant,
                      u64 ts_us, const char* text, u32 tlen){
    u8 rec[72 + 128];
    u32 tl = tlen;
    u32 rl = 72 + tl;
    put_le32(rec, rl);
    u8* c = rec + 4;
    c[0] = (u8)class_;
    c[1] = 0;
    c[2] = (u8)(tl & 0xFF); c[3] = (u8)(tl >> 8);
    put_le64(c + 4, actor);
    put_le64(c + 12, tenant);
    put_le64(c + 20, ts_us);
    put_le64(c + 28, s->next_seq);
    if (tl) memcpy(c + 36, text, tl);
    chain_step(s->h, c, 36u + tl, rec + 4 + 36u + tl);
    if (s->f && fwrite(rec, 1, rl, s->f) != rl) return A_ERR_IO;
    if (s->f && fflush(s->f) != 0) return A_ERR_IO;   /* verify reads the file */
    memcpy(s->h, rec + 4 + 36u + tl, 32);
    s->next_seq++;
    s->n_seg_entries++;
    s->entries++;
    if (ts_us > s->last_ts) s->last_ts = ts_us;
    return A_OK;
}

int a_audit_event(AAudit* s, u32 class_, u64 actor, u64 tenant,
                  u64 ts_us, const char* text){
    if (!s || !s->f) return A_ERR_IO;
    if (class_ == 0 || class_ > A_AUDIT_CLASS_MAX) return A_ERR_CORRUPT;
    if (s->broken) return A_ERR_TOOBIG;    /* fail-stop: the chain is known bad */

    char tbuf[A_AUDIT_TEXT_MAX];
    u32 tl = 0;
    if (text){
        while (tl < A_AUDIT_TEXT_MAX && text[tl]) tl++;
        if (tl) memcpy(tbuf, text, tl);
    }
    if (!s->last_ts) s->last_ts = ts_us;
    int rc = raw_append(s, class_, actor, tenant, ts_us, tl ? tbuf : NULL, tl);
    if (rc != A_OK) return rc;
    if (class_ == A_AUDIT_ANCHOR){
        s->anchors++;
        /* the anchor is the durability point (the header's law): fsync */
        if (s->f) (void)fsync(fileno(s->f));
    }

    /* the periodic anchor: seq%-cadenced, never wall-clock (determinism) */
    if (class_ != A_AUDIT_ANCHOR && s->next_seq % AUD_ANCHOR_EVERY == 0)
        rc = a_audit_digest_anchor(s);

    /* retention rollover: seal the segment with an anchor, then roll */
    if (s->n_seg_entries >= a_audit_seg_max()){
        if (rc == A_OK && class_ != A_AUDIT_ANCHOR)
            rc = a_audit_digest_anchor(s);
        if (rc == A_OK)
            rc = rollover(s, s->next_seq);
    }
    return rc;
}

void a_audit_event_default(u32 class_, u64 actor, u64 tenant,
                           u64 ts_us, const char* text){
    if (!g_audit) return;
    (void)a_audit_event(g_audit, class_, actor, tenant, ts_us, text);
}

int a_audit_digest_anchor(AAudit* s){
    if (!s || !s->f) return A_ERR_IO;
    char hex[65];
    static const char H[] = "0123456789abcdef";
    for (u32 i = 0; i < 32; i++){
        hex[2 * i]     = H[s->h[i] >> 4];
        hex[2 * i + 1] = H[s->h[i] & 15];
    }
    hex[64] = 0;
    return a_audit_event(s, A_AUDIT_ANCHOR, 0, 0, s->last_ts, hex);
}

/* ---- verify ----------------------------------------------------------------- */

int a_audit_verify(AAudit* s, u64* n_entries_out, u8 head_out[32],
                   u64* n_anchors_out, u64* first_bad_out){
    if (!s) return A_ERR_IO;
    if (first_bad_out) *first_bad_out = 0;
    u64 max_seg = 0, min_seg = 0, n_segs = 0;
    if (seg_scan(s->dir, &max_seg, &min_seg, &n_segs) != A_OK || !n_segs)
        return A_ERR_IO;

    char path[300];
    u8 h[32];
    u64 seq = 0, total = 0, anchors = 0;

    for (u64 seg = min_seg; seg <= max_seg; seg++){
        seg_path(s->dir, seg, path, sizeof path);
        FILE* f = fopen(path, "rb");
        if (!f){
            if (first_bad_out) *first_bad_out = seq ? seq : 1;
            s->broken = 1;
            return A_ERR_CORRUPT;              /* a hole in the sequence */
        }
        u64 idx = 0, base = 0;
        u8 link[32];
        if (seg_hdr(f, &idx, &base, link) != A_OK || idx != seg){
            fclose(f);
            if (first_bad_out) *first_bad_out = seq ? seq : 1;
            s->broken = 1;
            return A_ERR_CORRUPT;              /* header damage */
        }
        if (seg == min_seg){
            /* the walk's root: segment 0 must carry the GENESIS (verify
             * enforces it — a damaged seg-0 link is detectable); with
             * retention the oldest RETAINED segment is the trust root
             * (its predecessor is gone by policy — the documented
             * boundary) */
            if (min_seg == 0){
                u8 gen[32];
                genesis(gen);
                if (memcmp(link, gen, 32) != 0 || base != 1){
                    fclose(f);
                    if (first_bad_out) *first_bad_out = 1;
                    s->broken = 1;
                    return A_ERR_CORRUPT;
                }
            }
            memcpy(h, link, 32);
            seq = base;
        } else if (base != seq || memcmp(link, h, 32) != 0){
            fclose(f);
            if (first_bad_out) *first_bad_out = seq;
            s->broken = 1;
            return A_ERR_CORRUPT;              /* seal/link damage */
        }
        /* the enforced walk: recompute every h_i from the true cursor */
        for (;;){
            u8 rec[72 + 128];
            u8 lenb[4];
            size_t r = fread(lenb, 1, 4, f);
            if (r == 0) break;                       /* clean EOF */
            if (r < 4){                              /* torn mid-verify */
                fclose(f); s->broken = 1;
                if (first_bad_out) *first_bad_out = seq;
                return A_ERR_CORRUPT;
            }
            u32 rl = get_le32(lenb);
            if (rl < 72 || rl > sizeof rec ||
                fread(rec, 1, rl - 4, f) != rl - 4){
                fclose(f); s->broken = 1;
                if (first_bad_out) *first_bad_out = seq;
                return A_ERR_CORRUPT;
            }
            u32 tl = (u32)rec[2] | ((u32)rec[3] << 8);
            if (rec[0] == 0 || rec[0] > A_AUDIT_CLASS_MAX ||
                36u + tl + 32u != rl - 4u){
                fclose(f); s->broken = 1;
                if (first_bad_out) *first_bad_out = seq;
                return A_ERR_CORRUPT;
            }
            if (get_le64(rec + 28) != seq){
                fclose(f); s->broken = 1;
                if (first_bad_out) *first_bad_out = seq;
                return A_ERR_CORRUPT;               /* gap/reorder/insert */
            }
            u8 hh[32];
            chain_step(h, rec, 36u + tl, hh);
            if (memcmp(hh, rec + 36u + tl, 32) != 0){
                fclose(f); s->broken = 1;
                if (first_bad_out) *first_bad_out = seq;
                return A_ERR_CORRUPT;               /* the modified row */
            }
            memcpy(h, hh, 32);
            if (rec[0] == A_AUDIT_ANCHOR) anchors++;
            seq++; total++;
        }
        fclose(f);
    }
    s->broken = 0;
    if (n_entries_out) *n_entries_out = total;
    if (n_anchors_out) *n_anchors_out = anchors;
    if (head_out) memcpy(head_out, h, 32);
    return A_OK;
}

/* ---- the live counters ------------------------------------------------------- */

u64  a_audit_entries(const AAudit* s){ return s ? s->entries : 0; }
u64  a_audit_total(const AAudit* s){ return s ? s->next_seq - 1 : 0; }
u64  a_audit_anchors(const AAudit* s){ return s ? s->anchors : 0; }
void a_audit_head(const AAudit* s, u8 out[32]){
    if (s && out) memcpy(out, s->h, 32);
    else if (out) genesis(out);
}
