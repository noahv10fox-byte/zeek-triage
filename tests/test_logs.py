"""Tests for zeek_triage.logs."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from zeek_triage.logs import (
    InputError,
    Thresholds,
    analyze_connections,
    analyze_files,
    analyze_queries,
    format_zeek_time,
    parse_log,
    parse_zeek_time,
)

CONN_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "service",
    "duration",
    "orig_bytes",
    "resp_bytes",
    "conn_state",
]
DNS_FIELDS = [
    "ts",
    "uid",
    "id.orig_h",
    "id.orig_p",
    "id.resp_h",
    "id.resp_p",
    "proto",
    "trans_id",
    "query",
    "qtype_name",
    "rcode_name",
    "answers",
]


def write_tsv(path: Path, fields: list[str], rows: list[Any]) -> Path:
    lines = ["#separator \\x09", "#empty_field\t(empty)", "#unset_field\t-"]
    lines.append("#fields\t" + "\t".join(fields))
    for row in rows:
        if isinstance(row, str):
            lines.append(row)
        else:
            lines.append("\t".join("-" if cell is None else str(cell) for cell in row))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def conn_row(**overrides: Any) -> dict[str, str | None]:
    row: dict[str, str | None] = {
        "ts": "1765832400.0",
        "uid": "C1",
        "id.orig_h": "10.0.0.5",
        "id.orig_p": "50000",
        "id.resp_h": "203.0.113.10",
        "id.resp_p": "443",
        "proto": "tcp",
        "service": "ssl",
        "duration": "1.0",
        "orig_bytes": "100",
        "resp_bytes": "200",
        "conn_state": "SF",
    }
    row.update(overrides)
    return row


def conn_cells(**overrides: Any) -> list[Any]:
    row = conn_row(**overrides)
    return [row[field] for field in CONN_FIELDS]


def dns_row(**overrides: Any) -> dict[str, str | None]:
    row: dict[str, str | None] = {
        "ts": "1765832400.0",
        "id.orig_h": "10.0.0.5",
        "id.resp_h": "192.0.2.53",
        "query": "example.com",
        "qtype_name": "A",
        "rcode_name": "NOERROR",
    }
    row.update(overrides)
    return row


def dns_cells(**overrides: Any) -> list[Any]:
    row = dns_row(**overrides)
    return [
        row["ts"],
        "C1",
        row["id.orig_h"],
        "50000",
        row["id.resp_h"],
        "53",
        "udp",
        "1",
        row["query"],
        row["qtype_name"],
        row["rcode_name"],
        "-",
    ]


def test_parse_conn_log(tmp_path: Path) -> None:
    path = write_tsv(
        tmp_path / "conn.log",
        CONN_FIELDS,
        [
            conn_cells(uid="C1"),
            conn_cells(uid="C2", ts="1765832500.0", service=None, duration=None),
            ["1765832600.0", "C3", "10.0.0.5", "51236", "198.51.100.10", "443"],
            "#close\t2026-12-15-21-05-00",
            "",
        ],
    )
    table = parse_log(path)
    assert table.kind == "conn"
    assert table.columns == tuple(CONN_FIELDS)
    assert len(table.rows) == 2
    assert table.malformed_lines == 1
    assert table.rows[0]["service"] == "ssl"
    assert table.rows[1]["service"] is None
    assert table.rows[1]["duration"] is None


def test_parse_log_with_wrong_columns_and_data_before_header(tmp_path: Path) -> None:
    path = tmp_path / "conn.log"
    path.write_text(
        "10.0.0.5\tdata\n"
        "#separator \\x09\n"
        "#fields\tts\tuid\tid.orig_h\n"
        "1.0\tC1\t10.0.0.5\n"
        "2.0\tC2\n"
        "\n"
        "3.0\tC3\t10.0.0.6\n",
        encoding="utf-8",
    )
    table = parse_log(path)
    assert table.kind == "conn"
    assert table.malformed_lines == 2
    assert [row["uid"] for row in table.rows] == ["C1", "C3"]


def test_parse_errors(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="cannot read"):
        parse_log(tmp_path / "missing.log")
    no_header = tmp_path / "conn.log"
    no_header.write_text("1\t2\t3\n", encoding="utf-8")
    with pytest.raises(InputError, match="no #fields"):
        parse_log(no_header)
    bad_header = tmp_path / "dns.log"
    bad_header.write_text("#fields\tts\t\tquery\n", encoding="utf-8")
    with pytest.raises(InputError, match="malformed #fields"):
        parse_log(bad_header)
    other = tmp_path / "weird.log"
    write_tsv(other, ["a", "b"], [["1", "2"]])
    with pytest.raises(InputError, match="unsupported log type"):
        parse_log(other)


def test_detect_kind_by_filename_and_fields(tmp_path: Path) -> None:
    dns_path = write_tsv(
        tmp_path / "dns.log", ["ts", "query", "qtype_name"], [["1.0", "example.com", "A"]]
    )
    assert parse_log(dns_path).kind == "dns"
    conn_path = write_tsv(
        tmp_path / "conn.log", ["ts", "orig_h", "resp_h"], [["1.0", "10.0.0.1", "-"]]
    )
    table = parse_log(conn_path)
    assert table.kind == "conn"
    assert table.rows[0]["resp_h"] is None


def test_parse_separator_fallbacks(tmp_path: Path) -> None:
    path = tmp_path / "conn.log"
    path.write_text(
        "#separator \\xZZ\n#fields\tts\tuid\tid.resp_h\n1.0\tC1\t192.0.2.1\n",
        encoding="utf-8",
    )
    assert parse_log(path).rows[0]["uid"] == "C1"
    comma = tmp_path / "dns.log"
    comma.write_text(
        "#separator ,\n#fields,ts,query,qtype_name\n1.0,Example.COM.,A\n",
        encoding="utf-8",
    )
    table = parse_log(comma)
    assert table.kind == "dns"
    assert table.rows[0]["query"] == "Example.COM."


def test_parse_time() -> None:
    assert parse_zeek_time("1765832400") == 1765832400.0
    assert parse_zeek_time(None) is None
    assert parse_zeek_time("abc") is None
    assert parse_zeek_time("nan") is None
    assert parse_zeek_time("inf") is None
    assert parse_zeek_time("1e300") is None
    assert format_zeek_time(None) is None
    assert format_zeek_time(1e300) is None
    assert format_zeek_time(1765832400.5) == "2025-12-15T21:00:00.500Z"


def test_analyze_connections() -> None:
    rows = [
        conn_row(duration="7200.0", orig_bytes="1000", resp_bytes="2000"),
        conn_row(
            uid="C2",
            ts="1765832500.0",
            service="http",
            duration="5.0",
            orig_bytes="9000000",
            resp_bytes="2000000",
            **{"id.orig_p": "50001", "id.resp_p": "80"},
        ),
        conn_row(
            uid="C3",
            ts="bad",
            service=None,
            duration=None,
            orig_bytes=None,
            resp_bytes="50",
            **{"id.orig_h": "10.0.0.7", "id.orig_p": "bad", "id.resp_h": "203.0.113.20"},
        ),
        conn_row(
            uid="C4",
            proto="udp",
            service="dns",
            duration="0.1",
            orig_bytes="40",
            resp_bytes="60",
            **{"id.resp_h": None, "id.resp_p": "53"},
        ),
    ]
    thresholds = Thresholds(long_duration_seconds=3600, long_bytes=10_000_000, repeat_threshold=2)
    long_convs, repeated = analyze_connections(rows, thresholds)
    assert [item["uid"] for item in long_convs] == ["C1", "C2"]
    assert long_convs[0]["reasons"] == ["duration"]
    assert long_convs[0]["src_ip"] == "10.0.0.5"
    assert long_convs[0]["timestamp"] == "2025-12-15T21:00:00.000Z"
    assert long_convs[1]["reasons"] == ["bytes"]
    assert long_convs[1]["total_bytes"] == 11000000
    assert len(repeated) == 1
    destination = repeated[0]
    assert destination["dest_ip"] == "203.0.113.10"
    assert destination["count"] == 2
    assert destination["ports"] == [80, 443]
    assert destination["services"] == ["http", "ssl"]
    assert destination["total_bytes"] == 11003000
    assert destination["first_seen"] == "2025-12-15T21:00:00.000Z"
    assert destination["last_seen"] == "2025-12-15T21:01:40.000Z"


def test_analyze_connections_both_reasons_and_threshold() -> None:
    rows = [
        conn_row(duration="10", orig_bytes="100", resp_bytes="50"),
        conn_row(uid="C2", ts=None, duration="3600", orig_bytes="20000000", resp_bytes=None),
    ]
    long_convs, repeated = analyze_connections(rows, Thresholds(repeat_threshold=1))
    assert [item["reasons"] for item in long_convs] == [["duration", "bytes"]]
    assert long_convs[0]["timestamp"] is None
    assert repeated[0]["ports"] == [443]
    assert repeated[0]["services"] == ["ssl"]
    assert repeated[0]["first_seen"] == "2025-12-15T21:00:00.000Z"


def test_analyze_queries() -> None:
    rows = [
        dns_row(query="Example.COM.", qtype_name="A"),
        dns_row(ts="1765832401.0", query="example.com", qtype_name="AAAA"),
        dns_row(query="rare.test", qtype_name="TXT", rcode_name="NXDOMAIN"),
        dns_row(ts="bad", query=None),
        dns_row(ts="bad", query="noclients.test", qtype_name=None, rcode_name=None),
    ]
    rare, total = analyze_queries(rows, Thresholds(rare_threshold=1))
    assert total == 4
    assert [item["query"] for item in rare] == ["noclients.test", "rare.test"]
    assert rare[0]["count"] == 1
    assert rare[0]["first_seen"] is None
    assert rare[0]["rcodes"] == []
    assert rare[1]["clients"] == ["10.0.0.5"]
    assert rare[1]["rcodes"] == ["NXDOMAIN"]
    assert rare[1]["qtypes"] == ["TXT"]
    all_rare, total = analyze_queries(rows, Thresholds(rare_threshold=2))
    assert total == 4
    assert [item["query"] for item in all_rare] == ["noclients.test", "rare.test", "example.com"]
    assert all_rare[-1]["count"] == 2
    assert all_rare[-1]["qtypes"] == ["A", "AAAA"]
    assert all_rare[-1]["clients"] == ["10.0.0.5"]


def test_analyze_files_combined(tmp_path: Path) -> None:
    conn = write_tsv(
        tmp_path / "conn.log",
        CONN_FIELDS,
        [
            conn_cells(uid="C1", duration="7200", orig_bytes="100", resp_bytes="200"),
            "bad",
        ],
    )
    dns = write_tsv(
        tmp_path / "dns.log",
        DNS_FIELDS,
        [
            dns_cells(query="rare.test", qtype_name="A", rcode_name="NXDOMAIN"),
            dns_cells(query="repeated.test"),
            dns_cells(query="repeated.test"),
        ],
    )
    report = analyze_files([conn, dns], Thresholds(repeat_threshold=2, rare_threshold=1))
    assert report["tool"] == "zeek-triage"
    assert report["version"] == "0.1.0"
    assert report["logs"]["conn"] == {"files": 1, "entries": 1, "malformed_lines": 1}
    assert report["logs"]["dns"] == {"files": 1, "entries": 3, "malformed_lines": 0}
    assert report["summary"]["connections"] == 1
    assert report["summary"]["dns_queries"] == 3
    assert report["summary"]["dns_unique_queries"] == 2
    assert report["summary"]["long_conversations"] == 1
    assert report["summary"]["repeated_destinations"] == 0
    assert report["summary"]["rare_queries"] == 1
    assert report["summary"]["malformed_lines"] == 1
    assert report["thresholds"]["repeat_threshold"] == 2
    assert report["inputs"] == [str(conn), str(dns)]


def test_analyze_files_errors(tmp_path: Path) -> None:
    with pytest.raises(InputError, match="no input logs"):
        analyze_files([])
    with pytest.raises(InputError, match="must be zero or positive"):
        analyze_files([tmp_path / "x.log"], Thresholds(long_duration_seconds=-1))
    with pytest.raises(InputError, match="repeat-threshold"):
        analyze_files([tmp_path / "x.log"], Thresholds(repeat_threshold=0))
    with pytest.raises(InputError, match="rare-threshold"):
        analyze_files([tmp_path / "x.log"], Thresholds(rare_threshold=-1))
    with pytest.raises(InputError, match="must be zero or positive"):
        analyze_files([tmp_path / "x.log"], Thresholds(long_bytes=-1))
