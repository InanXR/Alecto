# Bulk import and export with COPY

Directions for moving rows through the pgwire COPY protocol. COPY is
an engine/wire surface: the daemon at this tree serves HTTP CRUD and
does not open a SQL TCP port, so the flows below run through a pgwire
session (embedders/tests) or the query tools — a stock `psql \copy`
against a daemon needs a SQL listener that is not wired at this tree.

## Text form

Send `COPY <table> FROM STDIN` and stream TSV rows as CopyData (`d`)
messages terminated by CopyDone (`c`); the server answers CopyInResponse
(`G`) first and CommandComplete (`C`) `COPY <n>` at the end. Export uses
`COPY <table> TO STDOUT` / `COPY (SELECT ...) TO STDOUT` and receives
CopyOutResponse (`H`) + CopyData frames + CopyDone.

## Binary form (PGCOPY)

Item 55 added the PostgreSQL binary COPY format both ways: a header
(`PGCOPY\n\377\r\n\0`), 16-bit field count per tuple (big-endian, `-1`
sentinel for end of data), per-field 32-bit length + bytes, and the
trailer. `COPY <table> FROM STDIN BINARY` and
`COPY <table> TO STDOUT BINARY` round-trip through the same wire
session; the binary path carries split-chunk framing for large tuples.

## Transaction bracket

COPY inside `BEGIN ... COMMIT` buffers into the replicated transaction
bracket: the rows commit atomically with the bracket (the `'T'` wire
txn-state byte), and `ROLLBACK` discards them.

## Bulk through HTTP

The HTTP auto-CRUD surface accepts one row per `POST /<table>/<id>`
(JSON body with decimal-string u64 keys/values — see
[api-http.md](../reference/api-http.md)). Batch HTTP errors return
`errors[]` with per-item index and partial-success flag (Δ12).

## Gate

`bin/test_pgwire_v2 31337` covers the text/binary round-trips, the
in-bracket COPY, and the pipeline-mode Flush law; `bin/test_pgwire
31337` and `bin/test_pgwire_prod 31337` are the frozen wire anchors.
