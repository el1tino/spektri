# Security policy

Spektri is a security tool, so its own security matters. Thank you for taking the time
to report a problem.

## Reporting a vulnerability

Please report vulnerabilities privately through GitHub's private vulnerability
reporting:

<https://github.com/el1tino/spektri/security/advisories/new>

Please do not open a public issue, pull request or discussion for a suspected
vulnerability. If the link above does not offer a form, open an issue that asks for a
private contact and contains no details of the problem.

A useful report includes:

- the Spektri version (`spektri version`) and the policy bundle version;
- your operating system and Python version (`python -c "import ssl, sys; print(sys.version, ssl.OPENSSL_VERSION)"`);
- what you did, what you expected and what happened;
- a proof of concept, if you have one. Use only lab or loopback targets that you own.

Please leave out real scan results, scope files, host names or credentials from your
organisation. A share-mode report (`spektri report --redact share`) is safer if you
need to show output.

## What to expect

This is a small project maintained in the owner's own time, so these are aims rather
than guarantees:

- to acknowledge a report within 5 working days;
- to give a first assessment within 14 days;
- to fix critical issues as fast as possible and agree a disclosure date with you,
  normally within 90 days of the report.

If you have heard nothing after 10 working days, please send a reminder through the
same report.

You will be credited in the advisory unless you ask not to be.

## Scope

In scope:

- the `spektri` Python package and CLI in this repository;
- the signed policy bundles and their verification (`src/spektri/policy/`);
- the report templates, including anything that could make a report run script or
  leak data that redaction should remove;
- the safety controls: the scope guard, the rate limiter, the egress checks and the
  audit log;
- the CI workflows in `.github/workflows/`.

Especially interesting:

- any way to make Spektri contact a target that the scope file does not approve;
- any way to load a policy bundle that is not signed by both pinned keys, or to roll
  back to an older one;
- any way for a scanned server to execute code, write files or inject markup through
  a crafted handshake, certificate or banner;
- private keys, secrets or unredacted identifiers ending up in a database, log or
  report where they should not be.

Out of scope:

- findings in third-party dependencies that do not affect Spektri (report those
  upstream);
- the lab in `lab/`, which is a deliberately weak test network;
- denial of service against your own machine by scanning a very large scope with the
  safety limits raised (`--i-accept-load`, `--confirm-large-scope`).

## Safe harbour

Research done in good faith, against systems you own or are authorised to test, and in
line with this policy, will not lead to legal action from the maintainer. Never scan
or probe systems you do not have permission to test.

## Supported versions

Spektri is pre-1.0. Only the latest release and the repository's default branch receive
security fixes.
