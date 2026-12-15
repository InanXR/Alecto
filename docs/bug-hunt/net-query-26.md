# BUG-26: sync.c `a_sync_push` — req-id striding overflows u64 for large base ids, breaking idempotency
**Area:** net | **File:** src/net/sync.c:420-439 | **Severity:** low

## Code
```c
420: #define A_SYNC_REQ_STRIDE 4096ull
422: int a_sync_push(ANode* node, u32 client_id, u64 req_id, const ASyncShape* s,
428:     u64 req = req_id;
429:     for (u32 i = 0; i < mut->n; i++){
...
435:         int rc = a_node_client_submit(node, client_id, req, op,
436:                                       band | k, v, NULL, push_sink, NULL);
437:         if (rc != A_OK) return rc;
438:         req += A_SYNC_REQ_STRIDE;
439:     }
```

## Why this is a bug
The stride design (documented at 412-419) assumes `req_id + i*4096` stays unique and strictly increasing. `req_id` is caller-supplied u64; for a base near `A_U64_MAX` (or simply `> 2^64 - n*4096`), `req += 4096` wraps to a *small* value. Two failures follow:

1. The wrapped ids can collide with ids this same client used earlier (the strictly-increasing contract the comment promises is violated), so the node's dedup cache / replicated session rows may silently drop mutations that were never applied.
2. The header contract "retransmitting the same (client, req) pair is dropped … makes retransmits idempotent" no longer identifies retransmits uniquely after wrap.

No overflow check exists on the addition.

## Reproduction / trigger
`a_sync_push(node, 1, A_U64_MAX - 100, shape, 64-row-batch, ...)` — the last ~25 submits wrap to 0, 4096, 8192 … colliding with whatever earlier session rows the client id used.

## Suggested fix
```c
if (req > A_U64_MAX - A_SYNC_REQ_STRIDE) return A_ERR_TOOBIG;  /* before the += */
```
(or clamp `req_id` at API entry).
