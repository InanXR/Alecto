/* Alecto — Copyright (c) 2026 Inan (the Alecto author), operating
 * under trade license issued by Netrakona Municipality, Bangladesh.
 * Licensed under the Business Source License 1.1 with the Alecto
 * Additional Use Grant — see LICENSE in the repository root.
 * Change License: Apache-2.0; Change Date: 2030-12-31.
 */
/* Alecto — zero-dependency, crash-safe, distributed KV database.
 * Common definitions. C17, libc only.
 *
 * Data model: fixed-width ordered map of u64 -> u64 (TigerBeetle-style
 * fixed-width design: SIMD-friendly, no variable-length encoding).
 */
#ifndef ALECTO_H
#define ALECTO_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

typedef uint8_t  u8;
typedef uint16_t u16;
typedef uint32_t u32;
typedef uint64_t u64;
typedef float    f32;     /* frozen wave-2 headers (vector/fts/hybrid) use it */
typedef int8_t   i8;
typedef int16_t  i16;
typedef int32_t  i32;
typedef int64_t  i64;

#define A_PAGE_SIZE   4096u
#define A_SECTOR      512u
#define A_MAX_NODES   16      /* max cluster members */
/* raft groups per cluster: the per-pair transport stream multiplexes
 * EVERY group over ONE connection (the frame's stream field is the
 * group; TiKV's model — 8 was never a transport limit, it was the
 * sharding constant's frozen alpha value). The RAISE sits with item
 * 43 (the plan's own seat: "A_MAX_GROUPS 8->256, scatter-gather..."),
 * because the raise is not free-standing: the CDC view-checkpoint
 * manifest (src/stream/cdc.c, CDC_MAN_LEN) stores a per-group
 * watermark slot per group and is a FROZEN catalog-blob format — the
 * raise must widen that format in the same commit (its owner's
 * format-law surface). The 0.0.2 transport gate
 * (tests/test_transport_mux.c) is written against the CONSTANT, so
 * the raise at 43 automatically re-runs the mux proof at the full
 * 64/256-group shape. */
#define A_MAX_GROUPS  8       /* raft groups per cluster (mux'd per pair) */
#define A_MAX_OPS     32      /* kv ops per tx / raft entry */
#define A_NAME_MAX    96

#define A_U64_MAX  UINT64_MAX
#define A_MAGIC(a,b,c,d) (((u32)(a)<<24)|((u32)(b)<<16)|((u32)(c)<<8)|(u32)(d))

/* ---- status codes ----
 * v2.1.2 (bug-hunt cross-cutting-01/02): the two API conventions the
 * catalog asked to be written down.
 *
 * (X1) PERSISTENCE BOUNDARY: these codes are PROCESS-LOCAL return
 * values. Nothing durable encodes them numerically — metadata, WAL
 * records and raft/replication frames carry their own magic + CRC +
 * structural fields, and a row's value is data, never an A_ERR_*.
 * A_ERR_CLOSED was renumbered -7 -> -9 when A_ERR_DIVERGED took -7
 * (v2.1.2); an old -7 in a LOG LINE predates the split and means
 * CLOSED. Wire peers never exchange these ints (pgwire maps rc's to
 * SQLSTATE strings; raft carries its own vote/reject fields). If a
 * future format ever wants to persist one, it must add a version tag
 * first — that is the whole migration story.
 *
 * (X2) RETURN SIGN CONVENTION: every function returning `int` uses
 * this block — 0 = A_OK, negative = an A_ERR_* code, positive (where
 * it appears) = a count. The handful of `u32`/`u64` returners are
 * VALUE functions (a_node_leader_hint's sentinel, a_node_shard_of's
 * group index, a_wal_seg's segment id, ...): they carry no error code
 * at all — their failure modes are documented at each declaration and
 * are never negative. Do not test a u32 returner for < 0.
 */
#define A_OK          0
#define A_ERR_IO     (-1)
#define A_ERR_NOMEM  (-2)
#define A_ERR_CORRUPT (-3)   /* checksum/magic failure — loud, never silent */
#define A_ERR_NOTFOUND (-4)
#define A_ERR_BUSY   (-5)
#define A_ERR_TOOBIG (-6)
#define A_ERR_DIVERGED (-7)  /* durable log diverged from the cluster inside
                              * the applied prefix: state untrustworthy */
#define A_ERR_WALHOLE  (-8)  /* hole in the WAL: a block was never durably
                              * flushed; the tail after it is torn */
#define A_ERR_CLOSED (-9)   /* (was -7: collided with A_ERR_DIVERGED) */
#define A_ERR_RANGE (-10)  /* u64 aggregate overflow (BUG-Q2): the SQL/
                              * pgwire surface types aggregates int8 (OID 20,
                              * signed) — a wrapped SUM is a valid-looking lie,
                              * so the fold fails loudly instead. PostgreSQL's
                              * own int8 sum overflow errors 22003; pgwire maps
                              * this code to exactly that. The kernel/qlang
                              * layer (qlang.h: "unsigned 64-bit, wrapping")
                              * keeps its documented wrap. */

/* little-endian encode/decode (x86-64 native LE; explicit for the wire) */
static inline void a_put_le16(u8* p, u16 v){ p[0]=(u8)v; p[1]=(u8)(v>>8); }
static inline void a_put_le32(u8* p, u32 v){ p[0]=(u8)v; p[1]=(u8)(v>>8); p[2]=(u8)(v>>16); p[3]=(u8)(v>>24); }
static inline void a_put_le64(u8* p, u64 v){ a_put_le32(p,(u32)v); a_put_le32(p+4,(u32)(v>>32)); }
static inline u16 a_get_le16(const u8* p){ return (u16)(p[0]|((u16)p[1]<<8)); }
static inline u32 a_get_le32(const u8* p){ return (u32)p[0]|((u32)p[1]<<8)|((u32)p[2]<<16)|((u32)p[3]<<24); }
static inline u64 a_get_le64(const u8* p){ return (u64)a_get_le32(p)|((u64)a_get_le32(p+4)<<32); }

static inline u64 a_min_u64(u64 a,u64 b){ return a<b?a:b; }
static inline u64 a_max_u64(u64 a,u64 b){ return a>b?a:b; }
static inline u32 a_min_u32(u32 a,u32 b){ return a<b?a:b; }

/* ---- fatal handling ---- */
struct AEnv;
typedef void (*AFatalFn)(struct AEnv* env, const char* msg);
void a_fatal(struct AEnv* env, const char* fmt, ...);

/* ---- misc ---- */
static inline u64 a_hash_mix64(u64 x){
    x += 0x9e3779b97f4a7c15ull;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ull;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebull;
    return x ^ (x >> 31);
}

#endif
