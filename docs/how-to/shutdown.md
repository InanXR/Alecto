# Shut down and supervise the daemon

Directions for shutdown semantics, log rotation, and systemd.

## The signal law

| signal | behavior |
| --- | --- |
| `SIGTERM` | graceful: checkpoint, close, exit 0; the log states "shutdown complete" |
| `SIGQUIT` | fast exit — crash-safe by design; the durable log replays at boot |
| `SIGUSR1` | the diagnostics dump (no exit) |
| `SIGHUP` | reopen the log sink (rotation by rename) |

Graceful is the default you want under a supervisor. Fast is safe —
that is what the WAL is for — it just leaves recovery work for the
next boot.

## systemd

```sh
bin/alectod --print-systemd-unit
```

Prints a ready-made unit file: the right `Type`, the watchdog socket
integration via `sd_notify` (a datagram write, zero dependencies), and
the graceful shutdown wiring. Drop it into `/etc/systemd/system/`,
adjust the paths, `systemctl daemon-reload && systemctl enable --now alecto`.

The unit integrates with the machine's own supervision laws: restart
on failure, the readiness protocol through the notify socket, and
SIGTERM on stop.
