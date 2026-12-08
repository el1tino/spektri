"""The only place Spektri opens network connections to scanned hosts.

Every connection goes through :func:`open_connection`, which (1) asks the scope guard
whether the exact (IP, port) pair was approved, (2) takes a rate-limiter slot and
(3) applies the timeout. A test checks that no other module calls
``asyncio.open_connection`` or ``socket.create_connection``.
"""

from __future__ import annotations

import asyncio
import ssl
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager, suppress
from typing import Protocol

from spektri.core.ratelimit import RateLimiter
from spektri.core.scope import AuthorizedEndpoint


class EgressGuard(Protocol):
    def assert_connect_allowed(self, ip: str, port: int) -> None: ...


Preamble = Callable[[asyncio.StreamReader, asyncio.StreamWriter, float], Awaitable[None]]


@asynccontextmanager
async def open_connection(
    endpoint: AuthorizedEndpoint,
    guard: EgressGuard,
    limiter: RateLimiter,
    *,
    preamble: Preamble | None = None,
    tls: ssl.SSLContext | None = None,
) -> AsyncIterator[tuple[asyncio.StreamReader, asyncio.StreamWriter]]:
    """Open one guarded, rate-limited connection to an approved endpoint.

    ``preamble`` runs a plaintext exchange first (STARTTLS). ``tls`` then upgrades the
    stream with the stdlib ssl module, sending SNI for hostnames only.
    """
    guard.assert_connect_allowed(endpoint.ip, endpoint.port)
    timeout = limiter.timeout
    async with limiter.slot(endpoint.ip):
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(endpoint.ip, endpoint.port), timeout
        )
        try:
            if preamble is not None:
                await asyncio.wait_for(preamble(reader, writer, timeout), timeout * 2)
            if tls is not None:
                await asyncio.wait_for(
                    writer.start_tls(tls, server_hostname=endpoint.sni or None), timeout
                )
            yield reader, writer
        finally:
            writer.close()
            with suppress(Exception):
                await asyncio.wait_for(writer.wait_closed(), 1.0)
