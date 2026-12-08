"""Exception types and the CLI exit codes they map to (spec 8.3)."""

from __future__ import annotations

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2
EXIT_SCOPE = 3


class SpektriError(Exception):
    """Base class for expected, user-facing errors."""

    exit_code = EXIT_ERROR


class ScopeViolation(SpektriError):
    """A target is outside the approved scope. It is logged and never probed."""

    exit_code = EXIT_SCOPE


class ScopeFileError(SpektriError):
    """The scope file is missing, malformed, expired or unapproved."""

    exit_code = EXIT_SCOPE


class PolicyError(SpektriError):
    """A policy bundle failed schema validation or loading."""


class PolicyVerificationError(PolicyError):
    """A policy bundle signature is missing or invalid, or the bundle is a rollback."""


class ParseError(SpektriError):
    """Data received from a scanned host could not be parsed.

    Every parser that reads bytes from the network raises only this type, which the
    fuzz tests check.
    """


class TargetError(SpektriError, ValueError):
    """A target string (host, host:port, proto://host:port) is malformed."""


class PrivilegeError(SpektriError):
    """Spektri was started as root without --allow-root."""
