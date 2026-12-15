/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_RLS_H
#define A_RLS_H
#include "alecto.h"

/* Row-Level Security: per-table policies as typed predicate ASTs over
 * session claims and row columns. Policies are catalog rows (replicated,
 * strictly serializable DDL); evaluation is pure, and Wave 2 injects the
 * AST into the query plan BEFORE predicate pushdown + JIT compilation so
 * security filters execute inside the same vectorized SIMD scan as user
 * WHERE filters — never as per-row interpreter callbacks. */

typedef enum {
    A_RLS_NONE  = 0,
    A_RLS_SELECT = 1, A_RLS_INSERT = 2, A_RLS_UPDATE = 4, A_RLS_DELETE = 8,
    A_RLS_ALL   = 15,
} ARlsOpMask;

typedef struct ARlsClaims {
    u64 uid;
    u64 tenant_id;
    u32 role;
    u32 _pad;
} ARlsClaims;

typedef struct ARlsPolicy ARlsPolicy;   /* opaque typed AST */

/* Policy expression language (case-insensitive keywords):
 *   operand: key | val | auth.uid() | auth.tenant_id() | auth.role()
 *            | <u64 literal> | <quoted string literal is NOT supported in
 *            wave 1 — u64 claims only>
 *   compare:  =  !=  <  <=  >  >=
 *   combine:  AND  OR  NOT  ( ... )
 * Example:  "auth.tenant_id() = key AND NOT (auth.role() = 99)"
 * The `key`/`val` operands are the row's u64 key and value (v1 data model;
 * Wave 2 extends to catalog columns). */
int  a_rls_parse(const char* expr, ARlsPolicy** out);
void a_rls_free(ARlsPolicy*);
int  a_rls_opmask(const ARlsPolicy*);          /* which ops the policy covers */

/* encode/decode for catalog storage (versioned blob) */
u32  a_rls_encode(const ARlsPolicy*, u8* buf, u32 cap);
int  a_rls_decode(const u8* buf, u32 len, ARlsPolicy** out);

/* pure evaluation: does the policy admit this row for this session?
 * A policy that references no claim functions is still evaluated normally
 * (a claim-free policy is a static filter). allow_out: 1 admit, 0 deny. */
int  a_rls_eval(const ARlsPolicy*, const ARlsClaims*,
                u64 row_key, u64 row_val, int* allow_out);

/* w-sec item 69: 1 when the policy's AST references session claims
 * (auth.uid()/auth.tenant_id()/auth.role()) — the per-principal class.
 * The EXPLAIN renderers suppress selectivity estimates on such scans
 * (the leak-census channel 1; see rls.c's header for the census). */
int  a_rls_references_claims(const ARlsPolicy*);

/* compile-to-predicate: expose the AST as a flat token list that the
 * Wave 2 JIT lowers into the scan kernel (kept opaque here). Returns
 * A_ERR_NOTFOUND if not yet lowered by Wave 2 — implement as a stable
 * serialized form of the same tokens parse produces. */
int  a_rls_tokens(const ARlsPolicy*, u8* buf, u32 cap, u32* len_out);

#endif
