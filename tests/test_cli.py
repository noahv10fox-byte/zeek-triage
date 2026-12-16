"""Tests for the zeek-triage command line interface."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from zeek_triage.cli import main

CONN_HEADER = (
    "#separator \\x09\n"
    "#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tproto\tservice"
    "\tduration\torig_bytes\tresp_bytes\tconn_state\n"
)


def _write_conn(path: Path) -> Path:
    path.write_text(
        CONN_HEADER
        + "1765832400.0\tC1\t10.0.0.5\t50000\t203.0.113.10\t443\ttcp\tssl\t7200\t100\t200\tSF\n"
        + "1765832401.0\tC2\t10.0.0.5\t50001\t203.0.113.10\t443\ttcp\tssl\t1\t100\t200\tSF\n",
        encoding="utf-8",
    )
    return path


def test_cli_report(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_conn(tmp_path / "conn.log")
    exit_code = main([str(path), "--repeat-threshold", "2", "--long-duration", "3600"])
    captured = capsys.readouterr()
    assert exit_code == 0
    report = json.loads(captured.out)
    assert report["summary"]["connections"] == 2
    assert report["summary"]["repeated_destinations"] == 1
    assert report["summary"]["long_conversations"] == 1
    assert report["thresholds"]["repeat_threshold"] == 2
    assert report["repeated_destinations"][0]["dest_ip"] == "203.0.113.10"
    assert report["long_conversations"][0]["uid"] == "C1"


def test_cli_missing_file(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    exit_code = main([str(tmp_path / "missing.log")])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert captured.out == ""
    assert "error: cannot read" in captured.err


def test_cli_invalid_threshold(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    path = _write_conn(tmp_path / "conn.log")
    exit_code = main([str(path), "--repeat-threshold", "0"])
    captured = capsys.readouterr()
    assert exit_code == 2
    assert "repeat-threshold must be at least 1" in captured.err
