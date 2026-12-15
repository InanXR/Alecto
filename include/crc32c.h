/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
#ifndef A_CRC32C_H
#define A_CRC32C_H
#include "alecto.h"

/* CRC32C (Castagnoli). Software slicing-by-8; deterministic everywhere.
 * Same polynomial as hardware SSE4.2 crc32 instruction (we stay pure
 * software so sim/real hashes are bit-identical regardless of host). */
u32 a_crc32c(const void* data, size_t len);
u32 a_crc32c_upd(u32 crc, const void* data, size_t len); /* running crc; start with 0 */
#endif
