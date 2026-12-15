# Configure the daemon

Directions for configuring `alectod` — the file format, the key set,
and the precedence law. The [key reference](../reference/config.md)
is the single source for every key's meaning.

## Generate a starting config

```sh
bin/alectod --print-config > alecto.conf
```

The output is a complete, commented, valid configuration — it parses
back to the same values. Edit it from there.

## The format

INI grammar: `[section]` headers (documentation only), `key = value`
lines, `#` or `;` comments. One file, shipped anywhere.

## Run with it

```sh
bin/alectod --config alecto.conf
```

The CLI wins over the file: `--config alecto.conf --http-port 9000`
starts with the file's values except the HTTP port.

## What you will configure in practice

| Key | Why you touch it |
| --- | --- |
| `dir` | the data directory — one per node, never shared |
| `id`, `peers`, `port-base` | the cluster shape (see [deploy](deploy-3node.md)) |
| `http-port` | the HTTP surface (0 = off: no /health, /metrics, CRUD) |
| `log-level`, `log-json`, `log-path` | the [logging](monitoring.md) knobs |
| `ckpt-ms` | the checkpoint cadence (default 5000 ms) |

Everything else has a working default; the full key set with types and
defaults lives in [the reference](../reference/config.md).
