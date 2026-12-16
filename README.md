# zeek-triage

`zeek-triage` is a small offline Python tool that reads Zeek TSV logs
(`conn.log` and `dns.log`) and extracts three things for triage: long
conversations, destinations contacted repeatedly, and rare DNS queries.
Version **0.1.0**.

It is defensive and analytical: it reads local files, never contacts the
network, and never modifies its inputs.

## What it does

- Parses Zeek TSV logs with `#separator` and `#fields` headers. Tab is the
  default separator; `\x09` and simple literal separators are supported.
- Recognizes `conn.log` and `dns.log` by their field names, with a fallback to
  the file name. Unsupported logs stop with exit code `2`.
- Treats `-`, `(empty)`, and empty cells as unset. Rows with the wrong number
  of cells are counted in `malformed_lines` and skipped.
- Supports both modern (`id.orig_h`, `id.resp_h`, `id.orig_p`, `id.resp_p`) and
  older (`orig_h`, `resp_h`, `orig_p`, `resp_p`) Zeek field names.
- For `conn.log`:
  - **Long conversations**: duration at or above `--long-duration` seconds
    (default 3600) or total bytes at or above `--long-bytes` (default 10 MiB).
  - **Repeated destinations**: destination IPs with at least
    `--repeat-threshold` connections (default 5), with port, service, byte, and
    first/last seen details.
- For `dns.log`:
  - **Rare queries**: normalized query names (lowercase, no trailing dot) seen
    at most `--rare-threshold` times (default 1), with qtypes, clients, rcodes,
    and first/last seen.
- Prints a JSON report with per-log file/row counts, the active thresholds, the
  three result lists, and a summary.

## Install

Python 3.10 or newer is required. The runtime has no third-party dependencies.

```bash
python -m pip install .
```

For development:

```bash
python -m pip install -e ".[dev]"
```

## Usage

```bash
zeek-triage conn.log
zeek-triage conn.log dns.log
zeek-triage conn.log --long-duration 600 --long-bytes 5000000
zeek-triage conn.log --repeat-threshold 10
zeek-triage dns.log --rare-threshold 2
python -m zeek_triage conn.log dns.log
```

Options:

| Option | Default | Meaning |
| --- | --- | --- |
| `--long-duration SECONDS` | `3600` | Minimum duration for a long conversation |
| `--long-bytes BYTES` | `10485760` | Minimum total bytes for a long conversation |
| `--repeat-threshold N` | `5` | Minimum connections to the same destination |
| `--rare-threshold N` | `1` | Maximum query count to still call a query rare |

Thresholds are inclusive for long conversations and repeated destinations
(`>=`), and inclusive for rare queries (`<=`). Exit codes: `0` when the report
is written, `2` when a file cannot be read, is not a supported Zeek log, or a
threshold is invalid. The report goes to stdout as JSON; errors go to stderr.

### Real output example

Input: `conn.log` with 9 rows and `dns.log` with 6 rows. The data includes one
long SSL session (7420.5 s), one 13,000,000-byte transfer, six connections to
`203.0.113.10`, and a few DNS names seen once.

Command:

```bash
zeek-triage conn.log dns.log
```

Real output:

```json
{
  "tool": "zeek-triage",
  "version": "0.1.0",
  "inputs": [
    "conn.log",
    "dns.log"
  ],
  "logs": {
    "conn": {
      "files": 1,
      "entries": 9,
      "malformed_lines": 0
    },
    "dns": {
      "files": 1,
      "entries": 6,
      "malformed_lines": 0
    }
  },
  "thresholds": {
    "long_duration_seconds": 3600.0,
    "long_bytes": 10485760,
    "repeat_threshold": 5,
    "rare_threshold": 1
  },
  "long_conversations": [
    {
      "ts": 1765832400.0,
      "timestamp": "2025-12-15T21:00:00.000Z",
      "uid": "C0001",
      "src_ip": "10.0.0.5",
      "src_port": 50001,
      "dest_ip": "203.0.113.10",
      "dest_port": 443,
      "proto": "tcp",
      "service": "ssl",
      "duration_seconds": 7420.5,
      "orig_bytes": 120000,
      "resp_bytes": 840000,
      "total_bytes": 960000,
      "conn_state": "SF",
      "reasons": [
        "duration"
      ]
    },
    {
      "ts": 1765832500.0,
      "timestamp": "2025-12-15T21:01:40.000Z",
      "uid": "C0007",
      "src_ip": "10.0.0.8",
      "src_port": 50007,
      "dest_ip": "198.51.100.20",
      "dest_port": 443,
      "proto": "tcp",
      "service": "ssl",
      "duration_seconds": 60.0,
      "orig_bytes": 9000000,
      "resp_bytes": 4000000,
      "total_bytes": 13000000,
      "conn_state": "SF",
      "reasons": [
        "bytes"
      ]
    }
  ],
  "repeated_destinations": [
    {
      "dest_ip": "203.0.113.10",
      "count": 6,
      "total_bytes": 1062100,
      "ports": [
        443
      ],
      "services": [
        "ssl"
      ],
      "first_seen": "2025-12-15T21:00:00.000Z",
      "last_seen": "2025-12-15T21:00:50.000Z"
    }
  ],
  "rare_queries": [
    {
      "query": "cdn.example.com",
      "count": 1,
      "qtypes": [
        "A"
      ],
      "clients": [
        "10.0.0.9"
      ],
      "rcodes": [
        "NOERROR"
      ],
      "first_seen": "2025-12-15T21:03:23.100Z",
      "last_seen": "2025-12-15T21:03:23.100Z"
    },
    {
      "query": "upd8-check.top",
      "count": 1,
      "qtypes": [
        "A"
      ],
      "clients": [
        "10.0.0.9"
      ],
      "rcodes": [
        "NXDOMAIN"
      ],
      "first_seen": "2025-12-15T21:03:24.100Z",
      "last_seen": "2025-12-15T21:03:24.100Z"
    },
    {
      "query": "update-microsoft.co",
      "count": 1,
      "qtypes": [
        "A"
      ],
      "clients": [
        "10.0.0.9"
      ],
      "rcodes": [
        "NXDOMAIN"
      ],
      "first_seen": "2025-12-15T21:03:25.100Z",
      "last_seen": "2025-12-15T21:03:25.100Z"
    }
  ],
  "summary": {
    "connections": 9,
    "dns_queries": 6,
    "dns_unique_queries": 4,
    "long_conversations": 2,
    "repeated_destinations": 1,
    "rare_queries": 3,
    "malformed_lines": 0
  }
}
```

## Development and tests

```bash
python -m pytest
ruff check .
ruff format --check .
mypy src
```

The tests cover TSV headers and separators, bad rows, unset cells, log type
detection, timestamp edge cases, long conversations by duration and bytes,
repeated destinations, rare queries, combined reports, threshold validation,
and CLI output and errors. CI runs Python 3.10, 3.11, and 3.12 with coverage
gating at 85%.

## Honest limits

- This is a triage helper for exported Zeek TSV logs, not a Zeek replacement
  and not a full Zeek log parser. JSON logs and binary PCAP are not read.
- Only `conn.log` and `dns.log` are understood. `http.log`, `ssl.log`,
  `files.log`, and others are rejected with exit code `2`.
- Long conversations use Zeek's reported `duration` and byte counters; if a
  row has unset values, that row is not long for the missing criterion.
- Rare queries are simply low-frequency names. A one-off look-up of a popular
  domain is reported as rare; this is not a domain-reputation score.
- Thresholds are fixed defaults that you can override; there is no baseline
  learning, whitelist, or per-host profiling.
- The whole logs are loaded into memory, so split very large captures before
  running the tool.
- Formulas are simple sums and counts; the tool does not correlate a
  connection with its DNS answer or build sessions.
