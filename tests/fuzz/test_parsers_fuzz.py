"""Every parser that reads bytes from a scanned host raises only ParseError.

These Hypothesis tests run in CI. ``fuzz_parsers.py`` in this directory drives the same
targets with Atheris for long coverage-guided runs.
"""

from __future__ import annotations

import asyncio
import contextlib
from collections.abc import Awaitable, Callable

from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from spektri.collectors.network import ssh_wire, starttls, tls_wire
from spektri.core import dnstxt
from spektri.core.errors import ParseError

FUZZ = settings(max_examples=400, deadline=None, suppress_health_check=[HealthCheck.too_slow])


def stream(data: bytes, read: Callable[[asyncio.StreamReader], Awaitable[object]]) -> None:
    async def go() -> None:
        reader = asyncio.StreamReader()
        reader.feed_data(data)
        reader.feed_eof()
        with contextlib.suppress(ParseError, starttls.StartTLSRefused):
            await asyncio.wait_for(read(reader), 1.0)

    asyncio.run(go())


def tls_like() -> st.SearchStrategy[bytes]:
    """Random bytes, half of them behind a plausible TLS handshake record header."""
    body = st.binary(max_size=600)
    framed = st.builds(
        lambda t, b: bytes([22, 3, 3]) + len(b).to_bytes(2, "big") + bytes([t]) + b,
        st.sampled_from([2, 11, 12, 14]),
        body,
    )
    return st.one_of(body, framed)


@FUZZ
@given(data=st.binary(max_size=600))
def test_server_hello(data: bytes) -> None:
    try:
        sh = tls_wire.parse_server_hello(data)
        _ = (sh.version, sh.selected_group, sh.is_hrr)
    except ParseError:
        pass


@FUZZ
@given(data=st.binary(max_size=600))
def test_certificate_list(data: bytes) -> None:
    with contextlib.suppress(ParseError):
        tls_wire.parse_certificate_list(data)


@FUZZ
@given(data=st.binary(max_size=300), suite=st.sampled_from([0xC02F, 0x009E, 0x009C, 0x1301]))
def test_server_key_exchange(data: bytes, suite: int) -> None:
    with contextlib.suppress(ParseError):
        tls_wire.parse_server_key_exchange(data, suite)


@FUZZ
@given(data=tls_like())
def test_read_server_response(data: bytes) -> None:
    stream(
        data,
        lambda r: tls_wire.read_server_response(r, want_certificates=True, want_key_exchange=True),
    )


@FUZZ
@given(data=st.binary(max_size=800))
def test_kexinit(data: bytes) -> None:
    with contextlib.suppress(ParseError):
        ssh_wire.parse_kexinit(data)
    stream(data, lambda r: ssh_wire.read_kexinit(r, 1.0))


@FUZZ
@given(line=st.text(max_size=300))
def test_banner(line: str) -> None:
    with contextlib.suppress(ParseError):
        ssh_wire.parse_banner(line)


@FUZZ
@given(data=st.binary(max_size=600))
def test_dns_response(data: bytes) -> None:
    with contextlib.suppress(ParseError):
        dnstxt.parse_txt_response(data)


@FUZZ
@given(data=st.binary(max_size=300))
def test_ldap_extended_response(data: bytes) -> None:
    with contextlib.suppress(ParseError, starttls.StartTLSRefused):
        starttls.parse_ldap_extended_response(data)


@FUZZ
@given(data=st.binary(max_size=400))
def test_smtp_and_imap_preambles(data: bytes) -> None:
    for preamble in (starttls.smtp, starttls.imap, starttls.pop3):

        async def go(preamble=preamble) -> None:  # type: ignore[no-untyped-def]
            reader = asyncio.StreamReader()
            reader.feed_data(data)
            reader.feed_eof()

            class Sink:
                def write(self, _: bytes) -> None: ...

                async def drain(self) -> None: ...

            with contextlib.suppress(ParseError, starttls.StartTLSRefused, TimeoutError):
                await preamble(reader, Sink(), 0.5)  # type: ignore[arg-type]

        asyncio.run(go())
