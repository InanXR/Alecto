# BUG-alpha-storage-09: The B4/B5 vrow masking silently revoked the "64-bit hash match" collision premise — a 48-bit vrow key that aliases a user key's intent anchor permanently aborts every writer of that key
**Area:** tx | **File:** src/tx/txn.c:306-319 (masked vrow key) × src/tx/txn.c:611-616 (limbo abort) × include/txn.h:29-33 (the revoked premise) | **Severity:** medium

## Code
```c
// include/txn.h:29-33 — the Wave-1 safety premise:
 *   Status anchors live at 0x7F00_xxxxxxxxxxxx (txn ids are allocated
 *   below 2^48 for exactly this reason); status spills live at
 *   0x7F01_xxxxxxxxxxxx — disjoint by construction. Intent value rows are
 *   hash-folded: collisions with a user intent anchor require a 64-bit
 *   hash match and are rejected as unreachable for Wave 1 ...

// src/tx/txn.c:306-319 — B4/B5's masked fold (v2.1.2):
static u64 intent_vrow_key(u64 k, u64 txn_id){
    /* ... v2.1.2 (B4+B5's finding): the mix is now masked to the spill
     * band's 48 bits — the unmasked full-width hash landed 43.76% of
     * vrow keys in GROUP 1 ... */
    return A_TXN_INTENT_MARK ^ (a_hash_mix64(a_hash_mix64(k) ^ txn_id)
                                & TXN_STATUS_SPILL_MASK);   // ← 48-bit mask
}

// The anchor keys it can now collide with (a_txn_intent_key):
//   k ^ 0xA000000000000000  for ANY user key k — i.e. the same
//   0xA000… | <48-bit payload> space.

// src/tx/txn.c:607-616 — what a collision does to writers of k:
        if (a_db_get(db, a_txn_status_key(who), &w, 0) != A_OK){
            /* limbo anchor (intent, no status): in flight or dead —
             * never overwrite what we cannot resolve */
            t->state = TXS_ABORTED;
            return A_ERR_BUSY;
        }
```

## Why this is a bug
The header's collision-unreachability argument was written when vrow keys
were the *full-width* hash: an anchor equals a vrow only if the user key
`k` literally equals a 64-bit `a_hash_mix64` output — a 2^-64 event per
pair, genuinely unreachable. B4/B5's fix masked the fold to 48 bits (the
correct call for group colocation — the unmasked hash put 43.76% of vrows
in the wrong shard group), but nobody re-audited the anchor-alias premise
the mask destroys:

* anchor keys are `0xA000… | k` for *arbitrary user keys* `k` — in
  particular any key whose value fits in 48 bits (every SQL-logical key is
  40-bit by plan.c's `A_SQL_KEY_BITS` law; every sim key is tiny);
* vrow keys are now `0xA000… | hash48(k, txn)`, values in the same
  low-48-bit space.

So the collision the header called unreachable is now a plain 48-bit
birthday event, and the file's own run-rate math says so: at ~2^24 live
keys and ~2^24 vrows the expected collision count is
`2^24 · 2^24 / 2^48 ≈ 1` — order-unity at exactly the scales the ledger
and gauntlet phases drive.

The interaction consequence is uniquely bad because of the limbo-anchor
law: when txn T's vrow for key `k'` lands exactly on the *anchor key of an
unrelated user key* `k` (i.e. `intent_vrow_key(k',T) == k ^
A_TXN_INTENT_MARK`), every subsequent writer of `k` reads
`anchor(k) == I.v` — the vrow's *value word* interpreted as a txn id —
finds no status row at that garbage id, and takes the limbo path:
**terminal ABORT, "never overwrite what we cannot resolve"** — the key
becomes unwritable through the txn layer for as long as the phantom
anchor lives (until T is retention-swept, ≥ the 5 v-second window, and
longer if the sweep's gates refuse). Readers of `k` are fine (limbo →
plain row), so the outage is silent on the read path and absolute on the
write path — and each unlucky 48-bit match poisons a *different* user key.

## Reproduction / trigger
1. Deterministic search: for a fixed client/req_base/HLC domain, enumerate
   txn ids and keys until `intent_vrow_key(k', id) ^ A_TXN_INTENT_MARK`
   equals a chosen dense user key `k` (48-bit search — cheap offline; the
   harnesses' rng streams make it reproducible in-run).
2. Commit txn T containing `k'` (its vrow lands on `anchor(k)`), then
   attempt any txn writing `k`: `a_txn_commit` returns A_ERR_BUSY with
   `TXS_ABORTED` on the first stage pass — for every coordinator, until T
   is swept out of the band.

## Suggested fix
Close the alias class structurally rather than概率istically: reserve a
distinguishing bit pattern the 48-bit mask cannot reach — e.g. fold vrows
into `0xA000… | (1<<47) | hash47` (bit 47 set for vrows only; user keys and
intent anchors keep bit 47 clear under the 40-bit SQL law and the sim's
tiny keys), or move the vrow band to the unused `0xB` nibble
(`A_TXN_INTENT_MARK` occupies `0xA`; `a_cluster_shard_of` folds `0xB…`
the same way, so colocation is preserved). Either keeps B4/B5's group-0
property while making the anchor/vrow spaces disjoint by construction
again — and the header's "disjoint by construction" claim true.
