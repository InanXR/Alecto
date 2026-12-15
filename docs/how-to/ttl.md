# TTL: expire rows on a schedule

Directions for table-level time-to-live: rows disappear from reads
after their expiry and are physically reclaimed by the background
sweeper.

## Declare it

```sql
CREATE TABLE sessions (k, v) TTL 3600;
```

`TTL <seconds>` at table creation. Every row written to the table
carries an absolute expiry on the database's TTL clock.

## The semantics you can rely on

- **Reads:** an expired row is invisible at current time (`SELECT` /
  `GET` see nothing), exactly as if it were deleted. `AS OF` reads
  replay history and are NOT filtered — time travel sees expired
  rows; present-time reads do not.
- **Deletion:** the 1 Hz maintenance sweeper pairs each expired row
  with a delete and commits through the same durable pipeline as any
  write — physical cleanup only, no correctness dependency on the
  sweeper running.
- **Crash safety:** a torn TTL record is corruption, refused loudly —
  never a silently immortal row.

## Verify

Write a row to a TTL table, wait past the window, read:

```sh
bin/alecto-jit run "SELECT v FROM sessions WHERE k = 1"
```

Empty. The TTL gate (`bin/test_ttl`, 214 checks) exercises expiry
visibility, sweeper reclamation, restarts mid-expiry, and the AS OF
replay law under the chaos model.
