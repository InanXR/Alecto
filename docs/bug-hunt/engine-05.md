# BUG-5: a_transport_send consumes a sequence number before it can fail — permanent receive-stream hole
**Area:** consensus | **File:** src/consensus/transport.c:89-120 | **Severity:** high

## Code
```c
 99:     u32 seq = p->next_send_seq++;
100:     TXBuf* b = &p->tx[seq % A_SND_WND];
101:     if (b->data){ free(b->data); if (p->inflight) p->inflight--; }
...
109:     u8 tmp[A_HDR + A_MAX_PAYLOAD];
110:     u32 n = a_frame_encode(tmp, sizeof tmp, &f);
111:     if (!n) return A_ERR_TOOBIG;
112:     b->data = (u8*)malloc(n);
113:     if (!b->data) return A_ERR_NOMEM;
```

## Why this is a bug
`p->next_send_seq++` happens before the two failure paths (frame-encode
TOOBIG at line 111 and the tx-buffer malloc at line 113) which return WITHOUT
recording any TXBuf for that seq. The receiver's `expect_seq` stalls at the
burned sequence number forever: every later frame for that peer is held in
`hold[]` (transport.c:222-241) and never delivered by deliver_ordered, while
the sender keeps allocating fresh seqs that can never be processed. There is no
retransmit for the gap (the retransmit loop walks `p->tx[s % A_SND_WND]` only,
transport.c:261-276, and the missing seq has no TXBuf). The peer's stream is
wedged permanently with no error signal — raft heartbeats and client replies to
that node are silently blackholed from that point on.

## Reproduction / trigger
Any a_transport_send whose malloc fails (line 112, e.g. under the harness VA
cap) or whose payload exceeds A_MAX_PAYLOAD after the seq was taken. One
failure = permanently dead one-way stream.

## Suggested fix
Reserve the seq only on success: compute/validate everything first, or roll back
`p->next_send_seq--` (and restore the freed old slot) on the error paths.
