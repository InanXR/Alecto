# BUG-1: a_frame_decode plen length check wraps in u32 — forged datagram causes ~4GiB OOB read (crash)
**Area:** consensus | **File:** src/consensus/proto.c:23-37 | **Severity:** high

## Code
```c
23: int a_frame_decode(const u8* buf, u32 len, AFrame* f){
24:     if (len < A_HDR) return A_ERR_CORRUPT;
25:     if (a_get_le32(buf) != A_FRAME_MAGIC) return A_ERR_CORRUPT;
26:     f->mtype = a_get_le16(buf+6);
27:     f->plen  = a_get_le32(buf+8);
28:     if (A_HDR + f->plen > len) return A_ERR_CORRUPT;
29:     f->payload = (u8*)buf + A_HDR;
30:     if (a_get_le32(buf+12) != a_crc32c(f->payload, f->plen)) return A_ERR_CORRUPT;
```

## Why this is a bug
`A_HDR` (40) and `f->plen` are both u32; `A_HDR + f->plen` is computed in 32-bit
arithmetic and wraps. For plen in [0xFFFFFFF8, 0xFFFFFFFF], `40 + plen` wraps to
[32, 39], which is `<= len` (len >= 40), so the bounds check passes. Line 30 then
runs CRC32C over ~4 GiB starting at `buf + A_HDR`, reading far past the datagram
buffer (64 KB max on the real transport) — an immediate out-of-bounds read that
either segfaults or faults inside the sim's heap. The decoder also never enforces
the protocol cap `A_MAX_PAYLOAD` (3800) on plen at all.

## Reproduction / trigger
Send any node a frame with magic 'AFRM' and plen = 0xFFFFFFF8 (e.g., 8 bytes
flipped in the header of a real datagram, or a hostile loopback peer — the real
transport is loopback UDP6, env.c real_send). `a_transport_input` →
`a_frame_decode` → OOB read. In the sim, a WAL/env bitflip corrupting the plen
field of a held frame in `deliver_ordered` reaches the same path.

## Suggested fix
```c
if (f->plen > A_MAX_PAYLOAD || (u64)A_HDR + f->plen > len) return A_ERR_CORRUPT;
```
(widen the addition to u64, and reject plen above the protocol cap).
