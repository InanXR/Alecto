/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_INTERP_H
#define A_INTERP_H
#include "qlang.h"

/* Tree-walking interpreter over packed row arrays. This is the "interpreted
 * loop" baseline the JIT must beat by >=3x on 10M-row filtered aggregations. */

u64  a_interp_eval(const AExpr* e, u64 k, u64 v);      /* predicate: 0/1 */
void a_interp_run(const AQuery* q, const u64* keys, const u64* vals, u64 n, AQOut* out,
                  int (*row_fn)(void* ctx, u64 k, u64 v), void* row_ctx);
#endif
