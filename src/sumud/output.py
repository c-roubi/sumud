"""Terminal output formatting.

Renders alerts as colored, boxed panels for the console, using the same palette
as the web dashboard: neon-green accent, gold for medium severity, red for high.
Colors are emitted as ANSI escape codes and can be disabled entirely (for pipes,
logs, or ``--no-color``).

Kept dependency-free on purpose: no rich/colorama, just plain ANSI, so the tool
has nothing extra to install for its default mode.
"""

from __future__ import annotations

import os
import sys
from dataclasses import dataclass

from sumud.models import Alert, Severity

# 24-bit ANSI color, matching the dashboard palette.
_RESET = "\033[0m"
_BOLD = "\033[1m"
_DIM = "\033[2m"


def _fg(hex_color: str) -> str:
    """Return the ANSI truecolor foreground escape for a ``#rrggbb`` string."""
    value = hex_color.lstrip("#")
    r, g, b = (int(value[i : i + 2], 16) for i in (0, 2, 4))
    return f"\033[38;2;{r};{g};{b}m"


# Palette shared with the dashboard.
_ACCENT = "#2bed33"   # neon green
_GOLD = "#e8b24f"     # medium severity
_RED = "#ff4d4d"      # high severity
_GREY = "#8a8f98"     # secondary text

_SEVERITY_COLOR = {
    Severity.INFO: _GREY,
    Severity.LOW: _ACCENT,
    Severity.MEDIUM: _GOLD,
    Severity.HIGH: _RED,
}


@dataclass(slots=True)
class Palette:
    """Resolves color usage based on whether output is a color-capable TTY."""

    enabled: bool

    def paint(self, text: str, hex_color: str, *, bold: bool = False) -> str:
        if not self.enabled:
            return text
        prefix = _fg(hex_color) + (_BOLD if bold else "")
        return f"{prefix}{text}{_RESET}"

    def dim(self, text: str) -> str:
        if not self.enabled:
            return text
        return f"{_DIM}{text}{_RESET}"

    def severity_color(self, severity: Severity) -> str:
        return _SEVERITY_COLOR[severity]


def should_use_color(no_color: bool) -> bool:
    """Decide whether to emit ANSI color.

    Honors ``--no-color`` and the conventional ``NO_COLOR`` environment
    variable, and disables color when stdout is not a terminal (for example when
    piping to a file), so logs stay clean.
    """
    if no_color or os.environ.get("NO_COLOR"):
        return False
    return sys.stdout.isatty()


def format_alert(alert: Alert, palette: Palette) -> str:
    """Render an alert as a bordered, colored panel.

    The border and rule name take the severity color; the body lists the source,
    a one-line summary, and any structured detail the detector attached.
    """
    color = palette.severity_color(alert.severity)
    label = alert.severity.value.upper()

    header = f" {alert.rule}  [{label}] "

    # Assemble the body lines first, then size the box to the widest one so no
    # content is clipped. A sensible minimum keeps short alerts from looking
    # cramped, and a cap keeps a very long summary from producing a huge box.
    key_width = max((len(k) for k in alert.detail), default=0)
    key_width = max(key_width, len("summary"))

    body: list[str] = [
        "",
        f"{'source':<{key_width}}  {alert.src_ip}",
        f"{'summary':<{key_width}}  {alert.summary}",
    ]
    body.extend(
        f"{key:<{key_width}}  {value}" for key, value in alert.detail.items()
    )
    body.append("")

    content_width = max(len(line) for line in (header, *body))
    width = min(max(content_width + 2, 46), 78)

    def edge(text: str) -> str:
        return palette.paint(text, color, bold=True)

    def row(text: str) -> str:
        clipped = text[: width - 2]
        padded = f" {clipped}".ljust(width)
        return edge("│") + padded + edge("│")

    def title_row(text: str) -> str:
        padded = text.ljust(width)
        return edge("│") + edge(padded) + edge("│")

    lines = [edge("┌" + "─" * width + "┐"), title_row(header)]
    lines.extend(row(line) for line in body)
    lines.append(edge("└" + "─" * width + "┘"))
    return "\n".join(lines)


def format_alert_line(alert: Alert, palette: Palette) -> str:
    """Render an alert as a single grep-friendly line (used by ``--quiet``)."""
    color = palette.severity_color(alert.severity)
    label = palette.paint(alert.severity.value.upper().ljust(6), color, bold=True)
    ts = palette.dim(f"{alert.ts:.2f}")
    return f"{ts}  {label}  {alert.rule:<12}  {alert.src_ip:<15}  {alert.summary}"


__all__ = [
    "Palette",
    "format_alert",
    "format_alert_line",
    "should_use_color",
]
