/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_AUDIT_H
#define A_AUDIT_H
#include "alecto.h"

/* Alecto w-sec item 70: the hash-chained audit store.
 *
 * WHAT IT IS. An append-only, tamper-evident event log for the security
 * perimeter: authentication outcomes, DDL, scope grants, policy denials
 * (the item-70 classes). Every entry is chained to its predecessor,
 *
 *     h_i = SHA-256( h_(i-1) || entry_i )
 *
 * with a fixed genesis hash, so any byte modification of any entry, any
 * reordering, any deletion between two live entries, and any truncation
 * past the last digest anchor is detectable by re-walking the chain
 * (a_audit_verify). "Tamper-evident by construction" means exactly this
 * and nothing more: there is no external-ledger claim, no Merkle
 * mountain range, no cryptographic seal against an attacker who can
 * rewrite the whole file AND every anchor copy — the honest boundary,
 * same law as the plan's row.
 *
 * THE PERIODIC DIGEST ANCHOR. Every A_AUDIT_ANCHOR_EVERY entries (and on
 * every explicit a_audit_digest_anchor call) an ANCHOR entry is appended
 * whose text is the current chain head. Because anchors are themselves
 * entries, the chain covers its own writes — the audit of the auditor
 * (the gate's own row). sys.audit_digest renders the live head (the
 * additive sysview row; catalog.c is not this wave's file).
 *
 * SEGMENTS + RETENTION. The store rolls to a new segment file every
 * ALECTO_AUDIT_SEG_MAX entries (default 1024, the retention config),
 * sealing the old one with a forced anchor. Segment n+1's header carries
 * segment n's sealed head, so removing or truncating any old segment
 * breaks the walk of the ones after it. ALECTO_AUDIT_RETAIN_SEGS caps
 * how many sealed segments stay in the directory (0 = keep all); the
 * oldest is deleted past the cap — deletion is honest (the head stays
 * verifiable within the retained window; the operator archives sealed
 * segments elsewhere when the law demands more).
 *
 * THE DEFAULT STORE (the error-slot precedent: one process, cooperative
 * single-threaded serving — g_pg_copy_req's law). a_audit_set_default
 * installs a process-global store; a_audit_event_default emits into it
 * and is a no-op when none is installed. Perimeter sites (pgwire auth,
 * the http/ws denial paths) emit through the default seam so landed
 * call sites never carry handle plumbing. Zero-dep, allocation-free on
 * the hot path beyond the entry append itself, deterministic output for
 * identical event streams (fixed-field canonical encoding, no
 * timestamps-of-opportunity: the caller supplies the clock).
 *
 * FORMAT LAW (the frozen-format scope note): each segment starts with a
 * versioned magic header; entries are fixed-lead little-endian records.
 * A future format bump changes the magic and refuses to open the old
 * file (no silent incompatibility). */

/* ---- event classes (the item-70 set + the item-80 rider) --------------- */
enum {
    A_AUDIT_AUTH_LOGIN  = 1,   /* successful authentication (pgwire SCRAM) */
    A_AUDIT_AUTH_FAIL   = 2,  /* failed authentication attempt */
    A_AUDIT_DDL         = 3,  /* CREATE/DROP/ALTER/TRUNCATE (statement text) */
    A_AUDIT_SCOPE_GRANT = 4,  /* a scoped api key bound to a session */
    A_AUDIT_DENIAL      = 5,  /* perimeter/policy refusal (origin, class wall) */
    A_AUDIT_BREAK_GLASS = 6,  /* item 80's unilateral recovery mode rider */
    A_AUDIT_ANCHOR      = 7,  /* internal: the periodic digest anchor */
};
#define A_AUDIT_CLASS_MAX 7

/* the maximum canonical entry payload (text) in bytes */
#define A_AUDIT_TEXT_MAX 128

typedef struct AAudit AAudit;

/* open/create the store rooted at dir (files: dir/audit-%05u.log).
 * Returns NULL only on OS failure (unwritable dir, read error). An
 * existing store is resumed: the chain continues from the last entry
 * (walked at open; a torn tail record — the previous process died
 * mid-append — is dropped and the walk ends at the last whole record,
 * which is the append-only contract). */
AAudit* a_audit_open(const char* dir);
void    a_audit_close(AAudit*);

/* append one event. actor/tenant identify the principal (0 = anonymous
 * perimeter peer); text is the event's canonical payload (statement
 * text, origin header, role name — truncated to A_AUDIT_TEXT_MAX).
 * ts_us is the CALLER-SUPPLIED microsecond clock (determinism law).
 * Returns A_OK, or A_ERR_* on I/O failure (the entry is not counted).
 * Appending is refused with A_ERR_TOOBIG when the store is suspended
 * (a_verify failed and the operator chose fail-stop — see below). */
int  a_audit_event(AAudit*, u32 class_, u64 actor, u64 tenant,
                   u64 ts_us, const char* text);
/* convenience: into the default store (no-op when none installed) */
void a_audit_event_default(u32 class_, u64 actor, u64 tenant,
                           u64 ts_us, const char* text);

/* force a digest anchor now (returns A_OK; the anchor entry is chained) */
int  a_audit_digest_anchor(AAudit*);

/* full-chain verify: re-walks every retained segment, recomputing the
 * chain. On success returns A_OK and fills the outputs (entry count
 * excluding nothing, the live head, sealed-anchor count). On any
 * inconsistency returns A_ERR_CORRUPT and *first_bad_out (when
 * non-NULL) receives the 1-based sequence number of the first entry
 * whose stored hash disagrees with the recomputation. */
int  a_audit_verify(AAudit*, u64* n_entries_out, u8 head_out[32],
                   u64* n_anchors_out, u64* first_bad_out);

/* the live counters (the sys.audit_digest row's sources) */
u64  a_audit_entries(const AAudit*);      /* entries appended this process */
u64  a_audit_total(const AAudit*);        /* the seq watermark: entries ever
                                           * appended (retention may have
                                           * deleted old bodies) */
void a_audit_head(const AAudit*, u8 head_out[32]);
u64  a_audit_anchors(const AAudit*);

/* the retention config, as the knobs parse it (test-facing; the env
 * names are ALECTO_AUDIT_SEG_MAX / ALECTO_AUDIT_RETAIN_SEGS) */
u64  a_audit_seg_max(void);       /* entries per segment; [64..1M], dflt 1024 */
u64  a_audit_retain_segs(void);   /* sealed segments kept; 0 = all */

/* ---- the default-store seam (process-global, the error-slot law) ------- */
void a_audit_set_default(AAudit*);       /* NULL detaches */
AAudit* a_audit_default(void);

#endif
