"""Read-only file access for collectors (spec 4.3, 4.6, 7).

Collectors never open files themselves; they get this opener through the collector
context. It refuses files over 5 MB and files of undeclared types, and stops at a
private-key header, recording only the path, header type and permissions.
"""

from __future__ import annotations

import re
import stat
from dataclasses import dataclass
from pathlib import Path

MAX_BYTES = 5 * 1024 * 1024
PRIVATE_KEY_HEADER = re.compile(rb"-----BEGIN ([A-Z0-9 ]*PRIVATE KEY)-----")


@dataclass(frozen=True)
class PrivateKeyMarker:
    """What Spektri records about a private-key file: never its content."""

    path: str
    header: str
    mode: str


@dataclass(frozen=True)
class SafeText:
    path: str
    text: str


class FileRefused(Exception):
    pass


def open_readonly(
    path: Path, allowed_suffixes: tuple[str, ...] | None = None
) -> SafeText | PrivateKeyMarker:
    """Read a text file under the collector rules.

    Returns a :class:`PrivateKeyMarker` instead of content when the first line is a
    private-key header, and raises :class:`FileRefused` for oversized, special or
    undeclared files.
    """
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode):
        raise FileRefused(f"{path}: symbolic links are not followed")
    if not stat.S_ISREG(info.st_mode):
        raise FileRefused(f"{path}: not a regular file")
    if info.st_size > MAX_BYTES:
        raise FileRefused(f"{path}: larger than 5 MB")
    if allowed_suffixes is not None and path.suffix.lower() not in allowed_suffixes:
        raise FileRefused(f"{path}: file type not declared by the collector")
    with path.open("rb") as handle:
        first_line = handle.readline(256)
        match = PRIVATE_KEY_HEADER.search(first_line)
        if match:
            return PrivateKeyMarker(
                path=str(path), header=match.group(1).decode(), mode=stat.filemode(info.st_mode)
            )
        rest = handle.read(MAX_BYTES)
    data = first_line + rest
    # A key block later in a file (e.g. a combined cert+key PEM): keep only the text before it.
    later = PRIVATE_KEY_HEADER.search(data)
    if later:
        data = data[: later.start()]
    return SafeText(path=str(path), text=data.decode("utf-8", errors="replace"))
