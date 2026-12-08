"""SSH collector (spec 4.4): banner + plaintext KEXINIT, then disconnect.

The negotiated algorithms are worked out the way RFC 4253 does it: the first
algorithm in the *client's* list that the server also supports. Spektri uses the
OpenSSH 10 client defaults, so "negotiated" means what a current OpenSSH client gets.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from typing import Any, ClassVar

from spektri import __version__
from spektri.collectors.base import Collector, CollectorContext
from spektri.collectors.network.ssh_wire import Banner, KexInit, read_banner, read_kexinit
from spektri.core.errors import ParseError, ScopeViolation
from spektri.core.models import Observation, Role
from spektri.core.net import open_connection
from spektri.core.scope import AuthorizedEndpoint

CLIENT_BANNER = f"SSH-2.0-Spektri_{__version__}\r\n".encode("ascii")

# OpenSSH 10.x client defaults (ssh_config(5)), most preferred first.
CLIENT_KEX = (
    "mlkem768x25519-sha256",
    "sntrup761x25519-sha512",
    "sntrup761x25519-sha512@openssh.com",
    "curve25519-sha256",
    "curve25519-sha256@libssh.org",
    "ecdh-sha2-nistp256",
    "ecdh-sha2-nistp384",
    "ecdh-sha2-nistp521",
    "diffie-hellman-group-exchange-sha256",
    "diffie-hellman-group16-sha512",
    "diffie-hellman-group18-sha512",
    "diffie-hellman-group14-sha256",
)
CLIENT_CIPHERS = (
    "chacha20-poly1305@openssh.com",
    "aes128-gcm@openssh.com",
    "aes256-gcm@openssh.com",
    "aes128-ctr",
    "aes192-ctr",
    "aes256-ctr",
)
CLIENT_MACS = (
    "umac-64-etm@openssh.com",
    "umac-128-etm@openssh.com",
    "hmac-sha2-256-etm@openssh.com",
    "hmac-sha2-512-etm@openssh.com",
    "hmac-sha1-etm@openssh.com",
    "umac-64@openssh.com",
    "umac-128@openssh.com",
    "hmac-sha2-256",
    "hmac-sha2-512",
    "hmac-sha1",
)
AEAD_CIPHERS = {"chacha20-poly1305@openssh.com", "aes128-gcm@openssh.com", "aes256-gcm@openssh.com"}
MAX_PARALLEL_ENDPOINTS = 64


def negotiate(client: Sequence[str], server: Sequence[str]) -> str | None:
    server_set = set(server)
    return next((alg for alg in client if alg in server_set), None)


class SSHCollector(Collector):
    name: ClassVar[str] = "ssh"
    kind: ClassVar[str] = "network"
    version: ClassVar[str] = "0.1.0"
    protocols: ClassVar[tuple[str, ...]] = ("ssh",)

    def required_permissions(self) -> list[str]:
        return [
            "Outbound TCP connections to approved SSH endpoints only",
            f"Identifies itself as {CLIENT_BANNER.decode().strip()}; never authenticates",
        ]

    def data_classes_touched(self) -> frozenset[str]:
        return frozenset({"ssh_kexinit", "service_banner"})

    async def collect(
        self, targets: Sequence[AuthorizedEndpoint], ctx: CollectorContext
    ) -> AsyncIterator[Observation]:
        gate = asyncio.Semaphore(MAX_PARALLEL_ENDPOINTS)

        async def run(target: AuthorizedEndpoint) -> list[Observation]:
            async with gate:
                if ctx.cancel.is_set():
                    return []
                return await self.scan_endpoint(target, ctx)

        tasks = [asyncio.create_task(run(t)) for t in targets]
        try:
            for done in asyncio.as_completed(tasks):
                for observation in await done:
                    yield observation
        finally:
            for task in tasks:
                task.cancel()

    async def probe(self, ep: AuthorizedEndpoint, ctx: CollectorContext) -> tuple[Banner, KexInit]:
        async with open_connection(ep, ctx.guard, ctx.rate_limiter) as (reader, writer):
            writer.write(CLIENT_BANNER)
            await writer.drain()
            # Each read has its own timeout; the overall limits stop a server that
            # trickles pre-banner lines or packets from holding the probe much longer.
            banner = await asyncio.wait_for(read_banner(reader, ctx.timeout), ctx.timeout * 2)
            kexinit = await asyncio.wait_for(read_kexinit(reader, ctx.timeout), ctx.timeout * 2)
            return banner, kexinit

    async def scan_endpoint(
        self, ep: AuthorizedEndpoint, ctx: CollectorContext
    ) -> list[Observation]:
        try:
            banner, kexinit = await self.probe(ep, ctx)
        except ScopeViolation:
            raise
        except TimeoutError:
            ctx.record_coverage(self.name, ep.location, "timeout", "no answer within the timeout")
            return []
        except ParseError as exc:
            status = "not-ssh" if "banner" in str(exc) else "error"
            ctx.record_coverage(self.name, ep.location, status, str(exc))
            return []
        except OSError as exc:
            ctx.record_coverage(self.name, ep.location, "unreachable", str(exc) or "refused")
            return []
        except Exception as exc:  # one endpoint must never abort the whole scan
            ctx.record_coverage(
                self.name, ep.location, "error", f"internal error: {type(exc).__name__}: {exc}"
            )
            return []
        observations = self.observations(ep, banner, kexinit, ctx.run_id)
        ctx.record_coverage(
            self.name, ep.location, "ok", f"{banner.software}; {len(observations)} observations"
        )
        return observations

    def observations(
        self, ep: AuthorizedEndpoint, banner: Banner, kex: KexInit, run_id: str
    ) -> list[Observation]:
        obs: list[Observation] = []

        def add(role: Role, raw: str, params: dict[str, Any], evidence: str) -> None:
            obs.append(
                Observation(
                    run_id=run_id,
                    collector=self.name,
                    location=ep.location,
                    host=ep.host,
                    port=ep.port,
                    protocol="ssh",
                    role=role,
                    raw_name=raw,
                    params=params,
                    evidence=evidence,
                )
            )

        add(
            Role.PROTOCOL,
            f"SSH-{banner.proto_version}",
            {"max": True, "primary": True},
            f"banner {banner.software}",
        )
        if banner.product:
            add(
                Role.LIBRARY,
                banner.product,
                {"version": banner.version, "software": banner.software},
                f"server banner {banner.raw[:120]}",
            )

        real_kex = kex.real_kex
        chosen_kex = negotiate(CLIENT_KEX, real_kex)
        pq = [k for k in real_kex if k.startswith(("mlkem", "sntrup"))]
        for alg in real_kex:
            add(
                Role.KEY_EXCHANGE,
                alg,
                {
                    "negotiated": alg == chosen_kex,
                    "primary": alg == chosen_kex,
                    "server_order": real_kex.index(alg),
                    "pq_offered": pq,
                    "strict_kex": "kex-strict-s-v00@openssh.com" in kex.kex_algorithms,
                },
                ("an OpenSSH 10 client negotiates " if alg == chosen_kex else "server offers ")
                + alg,
            )
        for alg in kex.server_host_key_algorithms:
            add(
                Role.SIGNATURE,
                alg,
                {"usage": "host-key", "primary": True},
                f"server host key algorithm {alg}",
            )

        ciphers = list(
            dict.fromkeys(kex.encryption_server_to_client + kex.encryption_client_to_server)
        )
        chosen_cipher = negotiate(CLIENT_CIPHERS, kex.encryption_server_to_client)
        for alg in ciphers:
            add(
                Role.CIPHER,
                alg,
                {"negotiated": alg == chosen_cipher, "primary": alg == chosen_cipher},
                f"server offers cipher {alg}",
            )
        macs = list(dict.fromkeys(kex.mac_server_to_client + kex.mac_client_to_server))
        chosen_mac = (
            None
            if chosen_cipher in AEAD_CIPHERS
            else negotiate(CLIENT_MACS, kex.mac_server_to_client)
        )
        for alg in macs:
            add(
                Role.HASH,
                alg,
                {"usage": "mac", "negotiated": alg == chosen_mac, "primary": alg == chosen_mac},
                f"server offers MAC {alg}",
            )
        return obs
