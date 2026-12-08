"""Coverage-guided fuzzing of every parser that reads data from scanned hosts (spec 10).

Usage (Atheris is not a dependency; install it in a throwaway environment):

    pip install atheris
    python tests/fuzz/fuzz_parsers.py -max_total_time=600

Any exception other than ParseError (or StartTLSRefused) is a bug.
"""

from __future__ import annotations

import sys

import atheris  # type: ignore[import-not-found]

with atheris.instrument_imports():
    from spektri.collectors.network import ssh_wire, starttls, tls_wire
    from spektri.core import dnstxt
    from spektri.core.errors import ParseError

SUITES = (0xC02F, 0x009E, 0x009C, 0x1301)


def one_input(data: bytes) -> None:
    if not data:
        return
    selector, payload = data[0] % 7, data[1:]
    try:
        if selector == 0:
            sh = tls_wire.parse_server_hello(payload)
            _ = (sh.version, sh.selected_group, sh.is_hrr)
        elif selector == 1:
            tls_wire.parse_certificate_list(payload)
        elif selector == 2:
            tls_wire.parse_server_key_exchange(
                payload[1:], SUITES[payload[0] % 4] if payload else 0
            )
        elif selector == 3:
            ssh_wire.parse_kexinit(payload)
        elif selector == 4:
            ssh_wire.parse_banner(payload.decode("utf-8", "replace"))
        elif selector == 5:
            dnstxt.parse_txt_response(payload)
        else:
            starttls.parse_ldap_extended_response(payload)
    except (ParseError, starttls.StartTLSRefused):
        pass


def main() -> None:
    atheris.Setup(sys.argv, one_input)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
