"""Tests for the command-line interface.

These drive ``main()`` directly with argument lists and capture output, so they
exercise argument parsing, the simulation path, alert rendering, JSON logging,
and exit codes without spawning a subprocess or needing capture privileges.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from sumud.cli import build_parser, main


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "sumud" in capsys.readouterr().out


def test_monitor_simulate_detects_and_summarizes(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["monitor", "--simulate", "--seed", "42", "--packets", "400",
                 "--no-color"])
    assert code == 0
    combined = capsys.readouterr()
    text = combined.out + combined.err
    # All three attack types should surface, and a summary should print.
    assert "port-scan" in text
    assert "syn-flood" in text
    assert "brute-force" in text
    assert "session summary" in text


def test_monitor_quiet_one_line_per_alert(
    capsys: pytest.CaptureFixture[str],
) -> None:
    code = main(["monitor", "--simulate", "--seed", "42", "--packets", "400",
                 "--no-color", "--quiet"])
    assert code == 0
    out = capsys.readouterr().out
    alert_lines = [ln for ln in out.splitlines() if "203.0.113.66" in ln]
    # One compact line per detected attack (three scenarios).
    assert len(alert_lines) >= 3


def test_monitor_json_log_is_valid_jsonl(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    log = tmp_path / "alerts.jsonl"
    code = main(["monitor", "--simulate", "--seed", "42", "--packets", "400",
                 "--no-color", "--quiet", "--json", str(log)])
    assert code == 0
    lines = log.read_text(encoding="utf-8").strip().splitlines()
    assert lines
    for line in lines:
        record = json.loads(line)
        assert {"ts", "rule", "severity", "src_ip", "summary"} <= record.keys()


def test_live_without_interface_is_usage_error() -> None:
    # argparse calls parser.error(), which exits with code 2.
    with pytest.raises(SystemExit) as exc:
        main(["monitor", "--live"])
    assert exc.value.code == 2


def test_interfaces_without_scapy_reports_friendly_error(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    import builtins

    real_import = builtins.__import__

    def fake_import(name: str, *args: object, **kwargs: object) -> object:
        if name == "scapy" or name.startswith("scapy."):
            raise ImportError("no scapy")
        return real_import(name, *args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(builtins, "__import__", fake_import)
    code = main(["interfaces"])
    assert code == 1
    err = capsys.readouterr().err
    assert "scapy" in err


def test_thresholds_are_parsed() -> None:
    parser = build_parser()
    args = parser.parse_args(["monitor", "--scan-ports", "7",
                              "--flood-threshold", "50"])
    assert args.scan_ports == 7
    assert args.flood_threshold == 50


def test_no_subcommand_is_error() -> None:
    with pytest.raises(SystemExit) as exc:
        main([])
    assert exc.value.code == 2


def test_benchmark_command_runs(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["benchmark", "--runs", "3", "--no-color"])
    assert code == 0
    out = capsys.readouterr().out
    assert "detection accuracy benchmark" in out
    assert "macro precision" in out
    assert "port-scan" in out


def test_benchmark_json_output(capsys: pytest.CaptureFixture[str]) -> None:
    import json
    code = main(["benchmark", "--runs", "2", "--json"])
    assert code == 0
    data = json.loads(capsys.readouterr().out)
    assert "macro_f1" in data
    assert "per_rule" in data


def test_benchmark_adaptive_flag(capsys: pytest.CaptureFixture[str]) -> None:
    code = main(["benchmark", "--runs", "2", "--adaptive", "--no-color"])
    assert code == 0
    assert "adaptive" in capsys.readouterr().out


def test_export_command_json(tmp_path: object,
                             capsys: pytest.CaptureFixture[str]) -> None:
    import json
    from pathlib import Path

    from sumud.models import Alert, Severity
    from sumud.storage import AlertStore

    assert isinstance(tmp_path, Path)
    db = tmp_path / "hist.db"
    store = AlertStore(db)
    store.add(Alert(ts=1.0, rule="port-scan", severity=Severity.HIGH,
                    src_ip="1.1.1.1", summary="s"))
    store.close()

    out_file = tmp_path / "out.json"
    code = main(["export", "--db", str(db), "--format", "json",
                 "-o", str(out_file)])
    assert code == 0
    data = json.loads(out_file.read_text())
    assert len(data) == 1
    assert data[0]["rule"] == "port-scan"
