"""Tests for terminal output formatting."""

from __future__ import annotations

from sumud.models import Alert, Severity
from sumud.output import Palette, format_alert, format_alert_line

_ALERT = Alert(
    ts=1700000000.0,
    rule="port-scan",
    severity=Severity.HIGH,
    src_ip="203.0.113.66",
    summary="28 distinct ports in 5.0s",
    detail={"ports": 28},
)


def test_plain_output_has_no_ansi() -> None:
    palette = Palette(enabled=False)
    text = format_alert(_ALERT, palette)
    assert "\033[" not in text
    assert "203.0.113.66" in text
    assert "28 distinct ports in 5.0s" in text


def test_colored_output_contains_ansi() -> None:
    palette = Palette(enabled=True)
    text = format_alert(_ALERT, palette)
    assert "\033[" in text


def test_box_expands_to_fit_long_summary() -> None:
    long_summary = "x" * 60
    alert = Alert(ts=0.0, rule="r", severity=Severity.LOW, src_ip="1.1.1.1",
                  summary=long_summary, detail={})
    palette = Palette(enabled=False)
    text = format_alert(alert, palette)
    # The full summary must appear; nothing important is clipped.
    assert long_summary in text


def test_box_rows_are_uniform_width() -> None:
    palette = Palette(enabled=False)
    lines = format_alert(_ALERT, palette).splitlines()
    widths = {len(line) for line in lines}
    assert len(widths) == 1  # every rendered row is the same visible width


def test_line_format_is_single_line() -> None:
    palette = Palette(enabled=False)
    line = format_alert_line(_ALERT, palette)
    assert "\n" not in line
    assert "HIGH" in line
    assert "port-scan" in line
