# BUG-48: a_rmsg_encode trusts the caller's qlen — memcpy reads past ARMsg.qtext when qlen > 128
**STATUS: FIXED — v2.1.2 backlog sweep batch 4 (the encoder refuses what the decoder always rejected).**
**Area:** consensus | **File:** src/consensus/proto.c:95-100 | **Severity:** low

## Code
```c
 95:         case PM_CLIENT_REQ:
 96:             PUT32(m->client_id); PUT64(m->req_id); PUT8(m->op); PUT64(m->k); PUT64(m->v);
 97:             PUT16((u16)m->qlen);
 98:             if (p + m->qlen > end) return 0;
 99:             memcpy(p, m->qtext, m->qlen); p += m->qlen;
100:             break;
```
(The decoder side bounds it correctly: proto.c:188 `if (m->qlen > sizeof m->qtext || ...) return A_ERR_CORRUPT;`.)

## Why this is a bug
The encoder validates m->qlen against the OUTPUT buffer but never against
`sizeof m->qtext` (128). qlen is a u16, so any producer that sets it above 128
makes line 99 read up to 65535 bytes past the ARMsg — an OOB READ whose bytes
then travel inside a valid, CRC'd protocol frame to the peer (information
disclosure into raft-replicated storage), or crash the encoder. Today's
in-tree producers clamp (a_node_client_submit: `if (l > sizeof m.qtext) l =
sizeof m.qtext;`), so reachability is future-caller misuse of the public
a_transport_send/a_rmsg_encode path — exactly the asymmetry the decoder guard
shows the authors intended to prevent.

## Reproduction / trigger
Build an ARMsg{.type=PM_CLIENT_REQ, .qlen=1000} and call a_rmsg_encode:
reads 1000 bytes from the 128-byte qtext.

## Suggested fix
`if (m->qlen > sizeof m->qtext) return 0;` alongside the existing end-check.
