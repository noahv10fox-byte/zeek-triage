# Changelog

All notable changes to this project are documented in this file.

## [0.1.0] - 2026-12-16

### Added

- Parse Zeek TSV `conn.log` and `dns.log` files with `#separator` and `#fields` headers.
- Detect long conversations by duration and byte thresholds.
- Aggregate repeated destination IPs with counts, ports, services, bytes, and first/last seen.
- Report rare DNS queries with qtypes, clients, rcodes, and first/last seen.
- JSON report with log statistics, thresholds, results, and a summary.
- CLI entry point `zeek-triage`.

[0.1.0]: https://github.com/noahv10fox-byte/zeek-triage/releases/tag/v0.1.0
