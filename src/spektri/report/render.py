"""JSON and self-contained HTML rendering (spec 8.4).

The HTML report is a single file: no JavaScript, no web fonts, no CDN. Its Content
Security Policy allows only the one inline stylesheet, by hash.
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
from importlib.resources import files
from pathlib import Path
from typing import Any

from jinja2 import Environment, StrictUndefined, select_autoescape

from spektri.core.errors import SpektriError
from spektri.report.context import PRIORITIES, plural

_TEMPLATES = files("spektri.report") / "templates"

STATUS_CLASS = {
    "approved": "ok",
    "approved-hybrid": "ok",
    "transitional": "warn",
    "deprecated": "bad",
    "disallowed": "bad",
    "unclassified": "muted",
}


def _style() -> str:
    return (_TEMPLATES / "report.css").read_text(encoding="utf-8")


def style_hash(css: str) -> str:
    digest = hashlib.sha256(css.encode("utf-8")).digest()
    return "sha256-" + base64.b64encode(digest).decode("ascii")


def csp(css: str) -> str:
    return (
        f"default-src 'none'; style-src '{style_hash(css)}'; img-src 'none'; "
        "base-uri 'none'; form-action 'none'"
    )


def _environment() -> Environment:
    env = Environment(
        autoescape=select_autoescape(default=True, default_for_string=True),
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
        keep_trailing_newline=True,
    )
    env.filters["status_class"] = lambda s: STATUS_CLASS.get(str(s), "muted")
    env.filters["pct"] = lambda v: f"{float(v):.0f}%"
    env.filters["plural"] = plural
    return env


def render_json(context: dict[str, Any]) -> str:
    return json.dumps(context, indent=2, sort_keys=False, ensure_ascii=False, default=str) + "\n"


def render_html(context: dict[str, Any]) -> str:
    css = _style()
    template = _environment().from_string(
        (_TEMPLATES / "report.html.j2").read_text(encoding="utf-8")
    )
    return template.render(r=context, css=css, csp=csp(css), priorities=PRIORITIES)


def write_report(content: str, path: Path) -> None:
    """Reports contain inventory data: create them owner-readable only."""
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            # The mode above applies only to new files; tighten one that already existed too.
            os.chmod(path, 0o600)
            fh.write(content)
    except OSError as exc:
        raise SpektriError(f"cannot write the report to {path}: {exc.strerror or exc}") from exc
