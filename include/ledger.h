/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_LEDGER_H
#define A_LEDGER_H
#include "alecto.h"

/* Native double-entry financial ledger (TigerBeetle-style): fixed-width
 * 128-bit integer balances, zero floating-point, atomic transfer batches,
 * two-phase pending transfers, hard invariants enforced at apply time.
 *
 * All state lives in replicated KV rows in reserved bands (catalog-managed
 * ranges); this module is the pure state machine + row codec that the raft
 * apply path and the Wave 4 DST call into. No I/O, fully deterministic. */

/* 128-bit signed integer: hi:lo two's complement, LE halves. */
typedef struct AI128 { u64 hi, lo; } AI128;

AI128 a_i128_from_u64(u64 v);
AI128 a_i128_from_i64(i64 v);
int   a_i128_to_i64(const AI128*, i64* out);        /* A_ERR_TOOBIG on truncation */
int   a_i128_add(AI128* acc, const AI128* b);       /* A_ERR_TOOBIG on overflow */
int   a_i128_sub(AI128* acc, const AI128* b);
int   a_i128_cmp(const AI128*, const AI128*);
int   a_i128_is_neg(const AI128*);
int   a_i128_is_zero(const AI128*);

/* transfer flags */
#define A_LGR_DEBITS_MUST_NOT_EXCEED_CREDITS  0x01   /* accounts may not go negative */
#define A_LGR_CREDITS_MUST_NOT_EXCEED_CREDITS 0x02   /* mint guard: credit side bounded */
#define A_LGR_VOID_ON_TIMEOUT                 0x04

typedef enum {
    A_TFR_NONE     = 0,     /* no transfer row */
    A_TFR_RESERVED = 1,     /* phase 1: amount moved debit->pending */
    A_TFR_POSTED   = 2,     /* phase 2: pending moved -> credit balance */
    A_TFR_VOIDED   = 3,     /* amount returned debit<-pending */
} ALedgerPhase;

typedef struct ATransfer {
    u64   id;                 /* unique, monotonic per ledger */
    u64   debit_account;
    u64   credit_account;
    AI128 amount;            /* must be strictly positive */
    u32   flags;
    u32   timeout_hlc_hi;    /* upper 32 bits of an HLC deadline (0 = none) */
    u64   user_data;         /* opaque (e.g. ledger txn id) */
} ATransfer;

typedef struct AAccount {
    u64   id;
    AI128 debits_posted;     /* running totals per TigerBeetle accounting */
    AI128 credits_posted;
    AI128 pending_out;      /* reserved, not yet posted (two-phase) */
    u32   flags;
    u32   _pad;
} AAccount;

typedef enum {
    A_LGR_OK = 0,
    A_LGR_ERR_INSUFFICIENT = 1,   /* would violate DEBITS_MUST_NOT_EXCEED_CREDITS */
    A_LGR_ERR_MINT_GUARD = 2,     /* would violate CREDITS_MUST_NOT_EXCEED_CREDITS */
    A_LGR_ERR_OVERFLOW = 3,
    A_LGR_ERR_BAD_STATE = 4,      /* transfer phase transition violated */
    A_LGR_ERR_AMOUNT = 5,         /* zero/negative amount, same account */
} ALedgerErr;

/* phase transitions over (accounts, transfer-row) pairs. Pure. */
int a_ledger_reserve(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                     const ATransfer* request, ALedgerErr* err);
int a_ledger_post(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                  ALedgerErr* err);
int a_ledger_void(AAccount* debit, AAccount* credit, ATransfer* tfr_row,
                  ALedgerErr* err);
/* timeout sweep decision: should a RESERVED row whose deadline (packed in
 * the row, against `now_hlc`) expire and void? */
int a_ledger_expired(const ATransfer* row, u64 now_hlc_phys);

/* batch atomicity: apply a whole batch (all reserves, or none — caller
 * supplies scratch copies; returns first failing index via err_index). */
int a_ledger_batch_reserve(AAccount* accts, u32 n_accts,
                           const ATransfer* reqs, u32 n_reqs,
                           ATransfer* rows_out, u32* err_index);

/* hard invariant: sum(debits_posted) + sum(pending_out) ==
 * sum(credits_posted) for the whole ledger; zero negative balances when
 * the DEBITS flag is set. Returns 0 = consistent. */
int a_ledger_check_conservation(const AAccount* accts, u32 n, ALedgerErr* err);

/* ---- row codec (reserved-band KV payloads) ---- */
u32  a_ledger_account_encode(u8* buf, u32 cap, const AAccount*);
int  a_ledger_account_decode(const u8* buf, u32 len, AAccount*);
u32  a_ledger_transfer_encode(u8* buf, u32 cap, const ATransfer*);
int  a_ledger_transfer_decode(const u8* buf, u32 len, ATransfer*);

#endif
