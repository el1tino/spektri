"""Reading the operator's own text files: scope, assets, local policy and CSV lists.

Spreadsheet programs and editors save text in more ways than plain UTF-8. Excel's
"CSV UTF-8" adds a byte-order mark, its plain "CSV" uses the Windows code page, its
"Unicode text" is UTF-16, and in most European locales it separates fields with ';'.
These helpers accept all of them, so a file that looks right on screen also loads.
"""

from __future__ import annotations

import codecs
import csv
import io
from dataclasses import dataclass
from pathlib import Path

from spektri.core.errors import SpektriError

CSV_DELIMITERS = (",", ";", "\t")


def decode_text(raw: bytes) -> str:
    """UTF-16 (with BOM), UTF-8 (with or without BOM), else Windows-1252."""
    if raw.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        return raw.decode("utf-16")
    try:
        return raw.decode("utf-8-sig")
    except UnicodeDecodeError:
        return raw.decode("cp1252", errors="replace")


def read_text(path: Path) -> str:
    """Read a text file the operator wrote. Raises OSError like ``Path.read_text``."""
    return decode_text(path.read_bytes())


def file_present(path: Path) -> bool:
    """Whether an optional file such as ./assets.yaml exists.

    Raises SpektriError when that cannot be told, for example when the working directory
    is not readable, rather than quietly running without the operator's file.
    """
    try:
        path.stat()
    except (FileNotFoundError, NotADirectoryError):
        return False
    except OSError as exc:
        raise SpektriError(f"cannot check for {path}: {exc.strerror or exc}") from exc
    return True


@dataclass(frozen=True)
class CsvTable:
    columns: list[str]  # lower-case, stripped header names
    rows: list[dict[str, str]]  # values stripped; missing cells are ""


def read_csv(path: Path) -> CsvTable:
    """Read a CSV file, detecting the delimiter from the header line."""
    try:
        text = read_text(path)
    except OSError as exc:
        raise SpektriError(f"cannot read {path}: {exc}") from exc
    header = next((line for line in text.splitlines() if line.strip()), "")
    delimiter = max(CSV_DELIMITERS, key=header.count)
    reader = csv.DictReader(io.StringIO(text, newline=""), delimiter=delimiter)
    try:
        columns = [c.strip().lower() for c in reader.fieldnames or [] if c]
        rows = [
            {k.strip().lower(): (v or "").strip() for k, v in row.items() if isinstance(k, str)}
            for row in reader
        ]
    except csv.Error as exc:
        raise SpektriError(f"{path} is not a valid CSV file: {exc}") from exc
    return CsvTable(columns, rows)
