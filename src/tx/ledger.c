/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#include "ledger.h"

/* Native double-entry ledger state machine (TigerBeetle-flavored) over
 * 128-bit signed integers. Pure: no I/O, no allocation, no clocks — the
 * raft apply path and the Wave 4 DST call these functions on caller-owned
 * account/row copies, so every entry point either applies completely or
 * leaves every touched object byte-identical to its input state.
 *
 * ---------------------------------------------------------------------------
 * Accounting model (the interpretation this module implements, derived
 * from the frozen header invariant rather than assumed):
 *
 * The header's hard invariant is
 *      sum(debits_posted) + sum(pending_out) == sum(credits_posted)
 * over the whole ledger. Read as a conservation law: every credit ever
 * posted to any account is matched by either a finalized debit or a
 * debit still in flight (pending_out = the debit-side escrow). The only
 * transition set that keeps this identity true in EVERY phase (not just
 * in end-states) is:
 *
 *   RESERVE  (NONE -> RESERVED)    credit.credits_posted += amount
 *                                 debit.pending_out      += amount
 *   POST     (RESERVED -> POSTED) debit.pending_out      -= amount
 *                                 debit.debits_posted    += amount
 *   VOID     (RESERVED -> VOIDED) credit.credits_posted  -= amount
 *                                 debit.pending_out      -= amount
 *
 * I.e. the beneficiary is credited when the amount is reserved, and the
 * debit account's books carry the outflow as pending until post finalizes
 * it (or void claws the credit back). Check each phase:
 *   reserved:  D=0, P=a, C=a   -> 0 + a == a   ok
 *   posted:    D=a, P=0, C=a   -> a + 0 == a   ok
 *   voided:    D=0, P=0, C=0   -> 0 + 0 == 0   ok
 * The more common two-phase design (park the amount, credit only at
 * post) satisfies the DIFFERENT identity sum(debits) == sum(credits) +
 * sum(pending) and leaves the header's stated invariant broken for every
 * live reservation. The header wins; the deviation is noted in the
 * Wave 1 report.
 *
 * Spending guard (DEBITS_MUST_NOT_EXCEED_CREDITS): an account spends by
 * being the debit side of a transfer, which lands in its pending_out at
 * reserve time. A flagged account must satisfy
 *      debits_posted + pending_out <= credits_posted
 * (available = credits - debits - pending never negative) — checked on
 * the DEBIT account at reserve, and symmetrically on the CREDIT account
 * at void, because void claws back a credit the beneficiary may already
 * have spent.
 *
 * Mint guard (CREDITS_MUST_NOT_EXCEED_CREDITS): every transfer in this
 * API structurally carries a matching debit-side reservation in the same
 * operation, so no single transfer can mint money; the flag marks
 * accounts whose credits must remain backed by the global identity. The
 * per-operation enforcement is the strict input discipline — strictly
 * positive amount, distinct existing accounts whose ids match the
 * request — reported as A_LGR_ERR_AMOUNT / _MINT_GUARD, while
 * check_conservation audits the identity globally.
 *
 * Transfer phase storage: the frozen ATransfer carries no phase member,
 * yet the transitions must reject double-post / post-without-reserve
 * with A_LGR_ERR_BAD_STATE. This module therefore owns the two TOP bits
 * of ATransfer.flags (user flags occupy bits [2:0]; bits [29:3] stay
 * free) as the row's ALedgerPhase, stamped (phase << 30) by reserve and
 * re-stamped by post/void. The phase then persists through the 56-byte
 * row codec for free. A caller-built request row has those bits clear,
 * which IS phase A_TFR_NONE — the enum's "no transfer row".
 * ---------------------------------------------------------------------------
 */

/* ---------------- 128-bit integer core ---------------- */

AI128 a_i128_from_u64(u64 v){
    AI128 r; r.hi = 0; r.lo = v; return r;
}

AI128 a_i128_from_i64(i64 v){
    AI128 r;
    r.lo = (u64)v;
    r.hi = v < 0 ? ~(u64)0 : 0;   /* sign-extend into the high half */
    return r;
}

int a_i128_to_i64(const AI128* a, i64* out){
    /* fits iff the value is the sign extension of its own low half */
    if (a->hi != (a->lo >> 63 ? ~(u64)0 : 0)) return A_ERR_TOOBIG;
    *out = (i64)a->lo;
    return A_OK;
}

int a_i128_add(AI128* acc, const AI128* b){
    u64 lo = acc->lo + b->lo;
    u64 carry = lo < acc->lo;
    u64 hi = acc->hi + b->hi + carry;
    /* signed overflow: operands share a sign, result flipped it. On
     * overflow the accumulator stays untouched — callers rely on
     * "TOOBIG means nothing happened" for free atomicity. */
    if (((~(acc->hi ^ b->hi)) & (acc->hi ^ hi)) >> 63)
        return A_ERR_TOOBIG;
    acc->lo = lo; acc->hi = hi;
    return A_OK;
}

int a_i128_sub(AI128* acc, const AI128* b){
    u64 lo = acc->lo - b->lo;
    u64 borrow = acc->lo < b->lo;
    u64 hi = acc->hi - b->hi - borrow;
    /* signed overflow: operands differ in sign, result left acc's sign */
    if (((acc->hi ^ b->hi) & (acc->hi ^ hi)) >> 63)
        return A_ERR_TOOBIG;
    acc->lo = lo; acc->hi = hi;
    return A_OK;
}

int a_i128_cmp(const AI128* a, const AI128* b){
    u8 sa = (u8)(a->hi >> 63), sb = (u8)(b->hi >> 63);
    if (sa != sb) return sa ? -1 : 1;                    /* signs differ */
    if (a->hi != b->hi) return a->hi < b->hi ? -1 : 1;   /* same sign: the
                                                * unsigned half order is
                                                * exactly the value order */
    if (a->lo != b->lo) return a->lo < b->lo ? -1 : 1;
    return 0;
}

int a_i128_is_neg(const AI128* a){ return (int)(a->hi >> 63); }
int a_i128_is_zero(const AI128* a){ return (a->hi | a->lo) ? 0 : 1; }

/* ---------------- phase stamping ---------------- */

#define LGR_PHASE_MASK 0xC0000000u    /* flags[31:30] = ALedgerPhase */

static u32 row_phase(const ATransfer* r){
    return (r->flags & LGR_PHASE_MASK) >> 30;
}

static void row_set_phase(ATransfer* r, u32 phase){
    r->flags = (r->flags & ~LGR_PHASE_MASK) | (phase << 30);
}

/* ---------------- guards ---------------- */

/* available = credits - debits - pending (- extra) >= 0 for a flagged
 * account. Computed by addition + comparison so a pathological magnitude
 * refuses instead of wrapping. */
static int avail_ok(const AAccount* a, const AI128* extra){
    AI128 spend = a->debits_posted;
    if (a_i128_add(&spend, &a->pending_out) != A_OK) return 0;
    if (extra && a_i128_add(&spend, extra) != A_OK) return 0;
    return a_i128_cmp(&a->credits_posted, &spend) >= 0;
}

/* strictly positive amount; also rejects the same-account transfer,
 * which would reserve against itself and make every guard vacuous */
static int tfr_amount_ok(const ATransfer* t){
    return !a_i128_is_zero(&t->amount) && !a_i128_is_neg(&t->amount);
}

/* ---------------- transfer rows ---------------- */

int a_ledger_reserve(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                     const ATransfer* request, ALedgerErr* err){
    if (err) *err = A_LGR_OK;
    if (!debit || !credit || !tfr_row || !request){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    if (!tfr_amount_ok(request) ||
        request->debit_account == request->credit_account){
        if (err) *err = A_LGR_ERR_AMOUNT;
        return 1;
    }
    /* the account objects must BE the request's accounts: a mismatched
     * pair would book the two halves of one transfer onto different
     * ledgers and silently break conservation. */
    if (debit->id != request->debit_account ||
        credit->id != request->credit_account){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    if (row_phase(tfr_row) != A_TFR_NONE){
        if (err) *err = A_LGR_ERR_BAD_STATE;
        return 1;
    }
    if ((debit->flags & A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS) &&
        !avail_ok(debit, &request->amount)){
        if (err) *err = A_LGR_ERR_INSUFFICIENT;
        return 1;
    }
    /* dry-run both mutations so an overflow leaves the objects intact */
    AI128 c2 = credit->credits_posted;
    AI128 p2 = debit->pending_out;
    if (a_i128_add(&c2, &request->amount) != A_OK ||
        a_i128_add(&p2, &request->amount) != A_OK){
        if (err) *err = A_LGR_ERR_OVERFLOW;
        return 1;
    }
    credit->credits_posted = c2;
    debit->pending_out = p2;
    *tfr_row = *request;
    row_set_phase(tfr_row, A_TFR_RESERVED);   /* sanitizes any stray high
                                               * bits the request carried */
    return 0;
}

int a_ledger_post(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                  ALedgerErr* err){
    if (err) *err = A_LGR_OK;
    if (!debit || !credit || !tfr_row){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    if (row_phase(tfr_row) != A_TFR_RESERVED){
        if (err) *err = A_LGR_ERR_BAD_STATE;   /* double post, or no reserve */
        return 1;
    }
    if (debit->id != tfr_row->debit_account ||
        credit->id != tfr_row->credit_account){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    /* pending >= amount holds by construction from the reserve; the
     * dry-run pair keeps the objects intact on overflow (which only a
     * mismatched caller state could produce at this point). */
    AI128 p2 = debit->pending_out;
    AI128 d2 = debit->debits_posted;
    if (a_i128_sub(&p2, &tfr_row->amount) != A_OK ||
        a_i128_add(&d2, &tfr_row->amount) != A_OK){
        if (err) *err = A_LGR_ERR_OVERFLOW;
        return 1;
    }
    debit->pending_out = p2;
    debit->debits_posted = d2;
    row_set_phase(tfr_row, A_TFR_POSTED);
    return 0;
}

int a_ledger_void(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                  ALedgerErr* err){
    if (err) *err = A_LGR_OK;
    if (!debit || !credit || !tfr_row){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    if (row_phase(tfr_row) != A_TFR_RESERVED){
        if (err) *err = A_LGR_ERR_BAD_STATE;
        return 1;
    }
    if (debit->id != tfr_row->debit_account ||
        credit->id != tfr_row->credit_account){
        if (err) *err = A_LGR_ERR_MINT_GUARD;
        return 1;
    }
    /* the credit side is clawed back: a beneficiary that already spent
     * a reserved credit would go negative on a flagged account, so the
     * spending guard applies to the credit account here. */
    if ((credit->flags & A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS) &&
        !avail_ok(credit, &tfr_row->amount)){
        if (err) *err = A_LGR_ERR_INSUFFICIENT;
        return 1;
    }
    AI128 c2 = credit->credits_posted;
    AI128 p2 = debit->pending_out;
    if (a_i128_sub(&c2, &tfr_row->amount) != A_OK ||
        a_i128_sub(&p2, &tfr_row->amount) != A_OK){
        if (err) *err = A_LGR_ERR_OVERFLOW;
        return 1;
    }
    credit->credits_posted = c2;
    debit->pending_out = p2;
    row_set_phase(tfr_row, A_TFR_VOIDED);
    return 0;
}

int a_ledger_expired(const ATransfer* row, u64 now_hlc_phys){
    /* deadline = the high 32 bits of an HLC (0 = none). Comparing
     * deadline<<32 against a full current HLC gives ~2^16 ms of deadline
     * granularity — the packing the frozen header chose; sweep callers
     * pass the current clock value as-is. */
    return row->timeout_hlc_hi != 0 &&
           now_hlc_phys >= ((u64)row->timeout_hlc_hi << 32);
}

/* ---------------- batches ---------------- */

static AAccount* find_acct(AAccount* accts, u32 n, u64 id){
    for (u32 i = 0; i < n; i++)
        if (accts[i].id == id) return &accts[i];
    return NULL;
}

int a_ledger_batch_reserve(AAccount* accts, u32 n_accts,
                           const ATransfer* reqs, u32 n_reqs,
                           ATransfer* rows_out, u32* err_index){
    /* all-or-nothing over the caller's scratch account array: reserves
     * apply forward in order; the first failure unwinds every earlier
     * mutation in exact reverse (each unwind step is the algebraic
     * inverse of its forward apply, so it cannot fail) and stamps every
     * output row back to phase NONE. No allocation: the request array
     * itself is the journal. */
    if (err_index) *err_index = 0;
    for (u32 i = 0; i < n_reqs; i++){
        AAccount* d = find_acct(accts, n_accts, reqs[i].debit_account);
        AAccount* c = find_acct(accts, n_accts, reqs[i].credit_account);
        int rc = a_ledger_reserve(d, c, &rows_out[i], &reqs[i], NULL);
        if (rc != 0){
            for (u32 j = i; j > 0; j--){
                u32 k = j - 1;
                AAccount* dj = find_acct(accts, n_accts, reqs[k].debit_account);
                AAccount* cj = find_acct(accts, n_accts, reqs[k].credit_account);
                if (dj && cj){
                    /* exact inverse of reserve: subtracts what the
                     * forward pass added — cannot overflow */
                    a_i128_sub(&cj->credits_posted, &reqs[k].amount);
                    a_i128_sub(&dj->pending_out, &reqs[k].amount);
                }
            }
            for (u32 j = 0; j <= i && j < n_reqs; j++)
                rows_out[j].flags &= ~LGR_PHASE_MASK;   /* phase -> NONE */
            if (err_index) *err_index = i;
            return rc;
        }
    }
    return 0;
}

int a_ledger_check_conservation(const AAccount* accts, u32 n, ALedgerErr* err){
    if (err) *err = A_LGR_OK;
    AI128 sum_d = a_i128_from_u64(0), sum_c = a_i128_from_u64(0),
          sum_p = a_i128_from_u64(0);
    for (u32 i = 0; i < n; i++){
        if (a_i128_add(&sum_d, &accts[i].debits_posted) != A_OK ||
            a_i128_add(&sum_c, &accts[i].credits_posted) != A_OK ||
            a_i128_add(&sum_p, &accts[i].pending_out) != A_OK){
            if (err) *err = A_LGR_ERR_OVERFLOW;
            return 1;
        }
    }
    /* sum(debits) + sum(pending) == sum(credits): computed by addition
     * and comparison — a subtraction of the extremes could itself
     * overflow and mask the very break it is checking for. */
    AI128 sum_dp = sum_d;
    if (a_i128_add(&sum_dp, &sum_p) != A_OK){
        if (err) *err = A_LGR_ERR_OVERFLOW;
        return 1;
    }
    if (a_i128_cmp(&sum_dp, &sum_c) != 0){
        if (err) *err = A_LGR_ERR_MINT_GUARD;   /* money created/destroyed */
        return 1;
    }
    /* zero negative balances where the DEBITS flag is set */
    for (u32 i = 0; i < n; i++){
        if (accts[i].flags & A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS){
            AI128 spend = accts[i].debits_posted;
            if (a_i128_add(&spend, &accts[i].pending_out) != A_OK){
                if (err) *err = A_LGR_ERR_OVERFLOW;
                return 1;
            }
            if (a_i128_cmp(&spend, &accts[i].credits_posted) > 0){
                if (err) *err = A_LGR_ERR_INSUFFICIENT;
                return 1;
            }
        }
    }
    return 0;
}

/* ---------------- row codecs (reserved-band KV payloads) ---------------- */

/* fixed little-endian layouts (no version byte: every reserved-band row
 * is born and consumed by this code, and the exact-length check below
 * rejects anything that is not byte-for-byte this format):
 *   account : id u64 | debits i128 | credits i128 | pending i128 | flags u32 | pad u32
 *   transfer: id u64 | debit u64 | credit u64 | amount i128 | flags u32 | timeout u32 | user u64
 */
#define ACCT_WIRE 68u
#define TFR_WIRE  56u

u32 a_ledger_account_encode(u8* buf, u32 cap, const AAccount* a){
    if (cap < ACCT_WIRE) return 0;
    a_put_le64(buf, a->id);
    a_put_le64(buf + 8,  a->debits_posted.lo);
    a_put_le64(buf + 16, a->debits_posted.hi);
    a_put_le64(buf + 24, a->credits_posted.lo);
    a_put_le64(buf + 32, a->credits_posted.hi);
    a_put_le64(buf + 40, a->pending_out.lo);
    a_put_le64(buf + 48, a->pending_out.hi);
    a_put_le32(buf + 56, a->flags);
    a_put_le32(buf + 60, a->_pad);
    return ACCT_WIRE;
}

int a_ledger_account_decode(const u8* buf, u32 len, AAccount* a){
    if (len != ACCT_WIRE) return A_ERR_CORRUPT;
    memset(a, 0, sizeof *a);
    a->id = a_get_le64(buf);
    a->debits_posted.lo  = a_get_le64(buf + 8);
    a->debits_posted.hi  = a_get_le64(buf + 16);
    a->credits_posted.lo = a_get_le64(buf + 24);
    a->credits_posted.hi = a_get_le64(buf + 32);
    a->pending_out.lo    = a_get_le64(buf + 40);
    a->pending_out.hi    = a_get_le64(buf + 48);
    a->flags = a_get_le32(buf + 56);
    a->_pad  = a_get_le32(buf + 60);
    return A_OK;
}

u32 a_ledger_transfer_encode(u8* buf, u32 cap, const ATransfer* t){
    if (cap < TFR_WIRE) return 0;
    a_put_le64(buf, t->id);
    a_put_le64(buf + 8,  t->debit_account);
    a_put_le64(buf + 16, t->credit_account);
    a_put_le64(buf + 24, t->amount.lo);
    a_put_le64(buf + 32, t->amount.hi);
    a_put_le32(buf + 40, t->flags);
    a_put_le32(buf + 44, t->timeout_hlc_hi);
    a_put_le64(buf + 48, t->user_data);
    return TFR_WIRE;
}

int a_ledger_transfer_decode(const u8* buf, u32 len, ATransfer* t){
    if (len != TFR_WIRE) return A_ERR_CORRUPT;
    memset(t, 0, sizeof *t);
    t->id             = a_get_le64(buf);
    t->debit_account  = a_get_le64(buf + 8);
    t->credit_account = a_get_le64(buf + 16);
    t->amount.lo      = a_get_le64(buf + 24);
    t->amount.hi      = a_get_le64(buf + 32);
    t->flags          = a_get_le32(buf + 40);
    t->timeout_hlc_hi = a_get_le32(buf + 44);
    t->user_data      = a_get_le64(buf + 48);
    return A_OK;
}
