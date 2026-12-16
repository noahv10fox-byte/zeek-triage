"""Read Zeek TSV logs and extract triage signals."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from zeek_triage import __version__

DEFAULT_LONG_DURATION = 3600.0
DEFAULT_LONG_BYTES = 10 * 1024 * 1024
DEFAULT_REPEAT_THRESHOLD = 5
DEFAULT_RARE_THRESHOLD = 1


class InputError(Exception):
    """Raised when an input log cannot be processed."""


@dataclass(frozen=True)
class LogTable:
    """A parsed Zeek TSV log."""

    path: str
    kind: str
    columns: tuple[str, ...]
    rows: tuple[dict[str, str | None], ...]
    malformed_lines: int


@dataclass(frozen=True)
class Thresholds:
    """Configurable triage thresholds."""

    long_duration_seconds: float = DEFAULT_LONG_DURATION
    long_bytes: int = DEFAULT_LONG_BYTES
    repeat_threshold: int = DEFAULT_REPEAT_THRESHOLD
    rare_threshold: int = DEFAULT_RARE_THRESHOLD


def _parse_separator(value: str) -> str:
    text = value.strip()
    if text.startswith("\\x") and len(text) == 4:
        try:
            return chr(int(text[2:], 16))
        except ValueError:
            return "\t"
    return text or "\t"


def _clean(value: str) -> str | None:
    stripped = value.strip()
    if stripped in ("", "-", "(empty)"):
        return None
    return stripped


def _detect_kind(columns: list[str], path: Path) -> str:
    names = set(columns)
    if "query" in names and names & {"qtype_name", "qtype", "rcode_name", "trans_id"}:
        return "dns"
    if names & {"duration", "orig_bytes", "resp_bytes", "conn_state"} and names & {
        "uid",
        "orig_h",
        "id.orig_h",
        "resp_h",
        "id.resp_h",
    }:
        return "conn"
    lowered = path.name.lower()
    if lowered.startswith("conn"):
        return "conn"
    if lowered.startswith("dns"):
        return "dns"
    raise InputError(f"{path}: unsupported log type (expected conn.log or dns.log fields)")


def parse_log(path: Path) -> LogTable:
    """Parse one Zeek TSV log file."""

    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        raise InputError(f"cannot read {path}: {exc}") from exc
    separator = "\t"
    columns: list[str] | None = None
    rows: list[dict[str, str | None]] = []
    malformed = 0
    for raw in text.splitlines():
        if not raw.strip():
            continue
        if raw.startswith("#"):
            if raw.startswith("#separator") and " " in raw:
                separator = _parse_separator(raw.split(" ", 1)[1])
            elif raw.startswith("#fields"):
                columns = [part.strip() for part in raw.split(separator)[1:]]
                if not columns or any(not column for column in columns):
                    raise InputError(f"{path}: malformed #fields header")
            continue
        if columns is None:
            malformed += 1
            continue
        parts = raw.split(separator)
        if len(parts) != len(columns):
            malformed += 1
            continue
        rows.append({column: _clean(part) for column, part in zip(columns, parts, strict=True)})
    if columns is None:
        raise InputError(f"{path}: no #fields header found")
    return LogTable(
        path=str(path),
        kind=_detect_kind(columns, path),
        columns=tuple(columns),
        rows=tuple(rows),
        malformed_lines=malformed,
    )


def _field(row: dict[str, str | None], *names: str) -> str | None:
    for name in names:
        value = row.get(name)
        if value is not None:
            return value
    return None


def _to_float(value: str | None) -> float | None:
    if value is None:
        return None
    try:
        return float(value)
    except ValueError:
        return None


def _to_int(value: str | None) -> int | None:
    number = _to_float(value)
    if number is None or number != number or number in (float("inf"), float("-inf")):
        return None
    return int(number)


def parse_zeek_time(value: str | None) -> float | None:
    """Parse a Zeek epoch timestamp."""

    number = _to_float(value)
    if number is None or number != number or number in (float("inf"), float("-inf")):
        return None
    try:
        datetime.fromtimestamp(number, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return number


def format_zeek_time(epoch: float | None) -> str | None:
    """Format a Zeek epoch timestamp as UTC with milliseconds."""

    if epoch is None:
        return None
    try:
        moment = datetime.fromtimestamp(epoch, tz=timezone.utc)
    except (OverflowError, OSError, ValueError):
        return None
    return moment.strftime("%Y-%m-%dT%H:%M:%S.") + f"{moment.microsecond // 1000:03d}Z"


def _client(row: dict[str, str | None]) -> str | None:
    return _field(row, "id.orig_h", "orig_h")


def analyze_connections(
    rows: list[dict[str, str | None]], thresholds: Thresholds
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return long conversations and repeated destinations for conn.log rows."""

    long_conversations: list[tuple[tuple[float, float, float], dict[str, Any]]] = []
    destinations: dict[str, dict[str, Any]] = {}
    for row in rows:
        origin = _client(row)
        destination = _field(row, "id.resp_h", "resp_h")
        ts = parse_zeek_time(row.get("ts"))
        duration = _to_float(row.get("duration"))
        orig_bytes = _to_int(_field(row, "orig_bytes", "orig_ip_bytes"))
        resp_bytes = _to_int(_field(row, "resp_bytes", "resp_ip_bytes"))
        total_bytes = (orig_bytes or 0) + (resp_bytes or 0)
        reasons: list[str] = []
        if duration is not None and duration >= thresholds.long_duration_seconds:
            reasons.append("duration")
        if total_bytes >= thresholds.long_bytes and total_bytes > 0:
            reasons.append("bytes")
        if reasons:
            record = {
                "ts": ts,
                "timestamp": format_zeek_time(ts),
                "uid": row.get("uid"),
                "src_ip": origin,
                "src_port": _to_int(_field(row, "id.orig_p", "orig_p")),
                "dest_ip": destination,
                "dest_port": _to_int(_field(row, "id.resp_p", "resp_p")),
                "proto": row.get("proto"),
                "service": row.get("service"),
                "duration_seconds": duration,
                "orig_bytes": orig_bytes,
                "resp_bytes": resp_bytes,
                "total_bytes": total_bytes,
                "conn_state": row.get("conn_state"),
                "reasons": reasons,
            }
            sort_key = (-(duration or 0.0), -float(total_bytes), -(ts or 0.0))
            long_conversations.append((sort_key, record))
        if destination is not None:
            entry = destinations.setdefault(
                destination,
                {
                    "dest_ip": destination,
                    "count": 0,
                    "total_bytes": 0,
                    "ports": set(),
                    "services": set(),
                    "first_ts": None,
                    "last_ts": None,
                },
            )
            entry["count"] += 1
            entry["total_bytes"] += total_bytes
            port = _to_int(_field(row, "id.resp_p", "resp_p"))
            if port is not None:
                entry["ports"].add(port)
            if row.get("service"):
                entry["services"].add(row["service"])
            if ts is not None:
                if entry["first_ts"] is None or ts < entry["first_ts"]:
                    entry["first_ts"] = ts
                if entry["last_ts"] is None or ts > entry["last_ts"]:
                    entry["last_ts"] = ts
    long_sorted = [record for _, record in sorted(long_conversations, key=lambda item: item[0])]
    repeated = [
        {
            "dest_ip": entry["dest_ip"],
            "count": entry["count"],
            "total_bytes": entry["total_bytes"],
            "ports": sorted(entry["ports"]),
            "services": sorted(entry["services"]),
            "first_seen": format_zeek_time(entry["first_ts"]),
            "last_seen": format_zeek_time(entry["last_ts"]),
        }
        for entry in sorted(
            destinations.values(), key=lambda item: (-item["count"], item["dest_ip"])
        )
        if entry["count"] >= thresholds.repeat_threshold
    ]
    return long_sorted, repeated


def analyze_queries(
    rows: list[dict[str, str | None]], thresholds: Thresholds
) -> tuple[list[dict[str, Any]], int]:
    """Return rare DNS queries and the total number of valid query rows."""

    queries: dict[str, dict[str, Any]] = {}
    total = 0
    for row in rows:
        raw_query = row.get("query")
        if raw_query is None:
            continue
        query = raw_query.rstrip(".").lower()
        if not query:
            continue
        total += 1
        entry = queries.setdefault(
            query,
            {
                "query": query,
                "count": 0,
                "qtypes": set(),
                "clients": set(),
                "rcodes": set(),
                "first_ts": None,
                "last_ts": None,
            },
        )
        entry["count"] += 1
        qtype = _field(row, "qtype_name", "qtype")
        if qtype:
            entry["qtypes"].add(qtype)
        client = _client(row)
        if client:
            entry["clients"].add(client)
        rcode = _field(row, "rcode_name", "rcode")
        if rcode:
            entry["rcodes"].add(rcode)
        ts = parse_zeek_time(row.get("ts"))
        if ts is not None:
            if entry["first_ts"] is None or ts < entry["first_ts"]:
                entry["first_ts"] = ts
            if entry["last_ts"] is None or ts > entry["last_ts"]:
                entry["last_ts"] = ts
    rare = [
        {
            "query": entry["query"],
            "count": entry["count"],
            "qtypes": sorted(entry["qtypes"]),
            "clients": sorted(entry["clients"]),
            "rcodes": sorted(entry["rcodes"]),
            "first_seen": format_zeek_time(entry["first_ts"]),
            "last_seen": format_zeek_time(entry["last_ts"]),
        }
        for entry in sorted(queries.values(), key=lambda item: (item["count"], item["query"]))
        if entry["count"] <= thresholds.rare_threshold
    ]
    return rare, total


def analyze_files(paths: list[Path], thresholds: Thresholds | None = None) -> dict[str, Any]:
    """Parse the given logs and build the JSON report."""

    if not paths:
        raise InputError("no input logs given")
    settings = thresholds or Thresholds()
    if settings.long_duration_seconds < 0 or settings.long_bytes < 0:
        raise InputError("long-duration and long-bytes must be zero or positive")
    if settings.repeat_threshold < 1:
        raise InputError("repeat-threshold must be at least 1")
    if settings.rare_threshold < 0:
        raise InputError("rare-threshold must be zero or positive")
    conn_rows: list[dict[str, str | None]] = []
    dns_rows: list[dict[str, str | None]] = []
    stats = {
        "conn": {"files": 0, "entries": 0, "malformed_lines": 0},
        "dns": {"files": 0, "entries": 0, "malformed_lines": 0},
    }
    for path in paths:
        table = parse_log(path)
        stats[table.kind]["files"] += 1
        stats[table.kind]["entries"] += len(table.rows)
        stats[table.kind]["malformed_lines"] += table.malformed_lines
        if table.kind == "conn":
            conn_rows.extend(table.rows)
        else:
            dns_rows.extend(table.rows)
    long_conversations, repeated_destinations = analyze_connections(conn_rows, settings)
    rare_queries, dns_query_total = analyze_queries(dns_rows, settings)
    unique_queries = {
        (row.get("query") or "").rstrip(".").lower() for row in dns_rows if row.get("query")
    }
    return {
        "tool": "zeek-triage",
        "version": __version__,
        "inputs": [str(path) for path in paths],
        "logs": stats,
        "thresholds": {
            "long_duration_seconds": settings.long_duration_seconds,
            "long_bytes": settings.long_bytes,
            "repeat_threshold": settings.repeat_threshold,
            "rare_threshold": settings.rare_threshold,
        },
        "long_conversations": long_conversations,
        "repeated_destinations": repeated_destinations,
        "rare_queries": rare_queries,
        "summary": {
            "connections": len(conn_rows),
            "dns_queries": dns_query_total,
            "dns_unique_queries": len(unique_queries),
            "long_conversations": len(long_conversations),
            "repeated_destinations": len(repeated_destinations),
            "rare_queries": len(rare_queries),
            "malformed_lines": stats["conn"]["malformed_lines"] + stats["dns"]["malformed_lines"],
        },
    }
