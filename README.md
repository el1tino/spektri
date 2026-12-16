# Spektri

*See your cryptography's spectrum, without touching it.*

Spektri is a local, read-only scanner for post-quantum cryptography (PQC) readiness.
It reads what your TLS, STARTTLS and SSH endpoints negotiate, checks the certificate
chains they present, and turns that into a prioritised migration plan with deadlines
from the EU PQC roadmap, NIS2, DORA and national guidance.

Everything runs on your machine. Spektri sends no telemetry, needs no account and does
not change anything on the systems it looks at.

> **Status: v0.1 + v0.2 core, alpha.** Network scanning, the signed policy bundle and
> the risk engine work. CBOM and SARIF output and the code and configuration collectors
> are planned for v0.3. See [Roadmap](#roadmap) and [Known deviations from the
> specification](#known-deviations-from-the-specification).

## What it finds

| Area | Examples |
|---|---|
| TLS key exchange | Whether X25519MLKEM768 (or another hybrid group) is negotiated or only supported; classical-only servers; pre-standard Kyber drafts |
| TLS versions and suites | TLS 1.3 missing, TLS 1.0/1.1 or SSL accepted, static RSA key transport, weak suites |
| Certificates | ECDSA P-256 intermediate CAs (Chrome and Edge distrust from 15 March 2027), quantum-vulnerable keys, RSA below 2048 bits, SHA-1 signatures, expiring certificates |
| SSH | Key exchange that current OpenSSH clients would negotiate, sntrup761 transitional hybrid, broken algorithms, host keys, OpenSSH older than 9.9 |
| STARTTLS | SMTP, IMAP, POP3 and LDAP, probed after the upgrade |

Each finding has a score from 0 to 100, a priority (P1 to P4), a deadline, a
remediation with a command to verify the fix, and references to the regulation behind
it.

## How it stays safe

Spektri is built so that running it against your own estate is boring for everyone
else on the network.

- **Scope first.** Nothing is contacted unless a scope file approves it. The file names
  an approver, a ticket, a validity window, and the hosts, CIDRs, ports and endpoints
  that may be probed. Excluded addresses (for example OT and ICS networks) are never
  touched.
- **Proof for internet targets.** A public host name is probed only if its domain
  publishes a DNS TXT record at `_spektri-scope.<domain>`. The record holds either the
  scope hash, which approves that exact file, or the public key that signed the scope,
  which approves every scope that key signs until the record is deleted (see
  [Renewing a scope](#renewing-a-scope)). Public IP literals are refused. Private and
  loopback addresses need no DNS proof. Spektri asks the system's DNS servers; set
  `SPEKTRI_DNS_SERVER` to use a specific one.
- **Gentle by default.** At most 10 new connections per second, one connection at a
  time per host, and a 5-second timeout. Raising these needs `--i-accept-load`. Scopes
  larger than a /16 need `--confirm-large-scope`.
- **Handshake only.** Spektri reads the server's hello, key exchange, certificates and
  SSH KEXINIT, then hangs up. It never completes authentication, never sends
  application data, never attempts downgrades or exploits, and never reads or stores
  private keys.
- **An egress guard.** Every socket goes through one module that checks the
  destination against the approved list. Tests check that no other module opens
  sockets.
- **A tamper-evident audit log.** Every scan, refusal, acceptance and purge is recorded
  in a hash chain. `spektri audit verify` detects edits and deletions.
- **Local data, kept private.** Results live in a SQLite database readable only by you
  (mode 0600). The newest 20 runs are kept; `spektri purge` deletes the rest on demand.
  Spektri refuses to run as root unless you pass `--allow-root`.
- **Reports that are safe to open and share.** HTML reports are a single file with no
  JavaScript and a strict Content Security Policy. `--redact share` replaces host
  names, IP addresses, people and paths with keyed pseudonyms before a report leaves
  your organisation.

Only scan systems you own or are authorised to test.

## Install

**Download (no Python needed).** Each release has a ready-to-run program for Windows,
macOS (Apple silicon) and Linux. Unzip it and double-click `spektri.exe` on Windows,
or run `./spektri` in a terminal. Check the download against its `.sha256` file.
Until the builds are code-signed, Windows shows "Windows protected your PC" the first
time: click *More info*, then *Run anyway*.

**With Python.** Spektri needs Python 3.12 or newer. Python 3.13 is recommended: on 3.12 the standard
library exposes only the leaf certificate, so intermediate CA checks (such as the P-256
CA rule) need 3.13.

```bash
pipx install git+https://github.com/el1tino/spektri
```

Or, from a checkout:

```bash
python3.13 -m venv .venv
.venv/bin/pip install -e .
```

The scanner detects hybrid ML-KEM groups from the raw handshake, so it works with any
OpenSSL version on the scanning machine.

## Quick start

Double-click Spektri, or run `spektri` with no arguments. Guided mode sets up a scope
file if the folder has none, shows what it will check, asks before it starts, scans,
and opens the report in your browser. `spektri start` does the same from a script.

Step by step instead:

```bash
spektri init
```

`init` asks six questions: which regulatory profiles apply, which targets and ports to
scan, who approved the scan and under which ticket, how long your data must stay
confidential (2, 7, 10 or 25 years), which OT addresses to exclude, and whether to run
a first scan. It writes `scope.yaml` and `assets.yaml`, signs the scope with your
Spektri key, and prints the DNS TXT record to publish for any internet domains.

Then scan and read the report:

```bash
spektri scan network --scope scope.yaml --report report.html
```

```bash
spektri plan
```

After fixing something, check that endpoint again:

```bash
spektri check tls://www.example.internal:443
```

A minimal scope file looks like this:

```yaml
version: 1
name: web-estate
approver: Jane Example (CISO)
ticket: CHG-1234
valid_from: '2026-12-08'
valid_until: '2027-01-07'
targets:
  hosts: [www.example.internal]
  cidrs: [10.20.0.0/24]
  ports: [443, 8443]
  endpoints: [ssh://10.20.0.5:22, smtp://mail.example.internal:25]
exclude:
  hosts: []
  cidrs: [10.20.0.128/25]   # OT network: never probe
```

`spektri scope show` lists exactly which targets a scope file would scan, and
`spektri scope hash` prints the TXT records for DNS proof.

### Renewing a scope

A scope is valid for a limited time (30 days by default). To make it valid from today
again, with the same targets:

```bash
spektri scope renew --scope scope.yaml
```

`renew` keeps the previous length unless you pass `--days`, can record a new
`--approver` or `--ticket`, and keeps the file's comments.

Every edit changes the scope hash, so a hash record in DNS would have to be replaced at
each renewal. Signed scopes avoid that. `spektri init`, `spektri scope renew` and
`spektri new-client` sign the scope with an Ed25519 key that Spektri creates on first
use in its data directory (`spektri where` shows the path; keep a backup). The domain
owner publishes one record that names the key:

```text
_spektri-scope.example.com. IN TXT "spektri-key=ed25519:aO0HT/qgPopDkYJ2xGzAHpeI5LyuKQzprjEGZvZAkjo="
```

That record approves every scope the key signs, for hosts in that domain, until the
owner deletes it. The dates, targets and exclusions still come from the signed scope.
If a signed file is edited by hand, the signature no longer matches and only a hash
record approves it; `spektri scope sign` signs it again. `spektri scope show` says who
signed a scope and whether the signature is valid.

## Assessment packs for clients

A consultant can prepare everything so that the client only double-clicks. One
command asks the client's name, who receives the results (remembered for next time)
and the same questions as `init`:

```bash
spektri new-client
```

It writes a signed scope into a folder named after the client (`Acme-Oy/`), builds
`Acme-Oy-spektri.zip` next to it and prints the DNS records the client publishes.
Started from a release build, it puts that program in the pack; otherwise pass
`--program spektri-0.1.0-windows-x64.zip`. Every question also has a flag, for
example `--client "Acme Oy" --target www.acme.example --approver CISO --ticket ENG-14 -y`.
Double-clicking Spektri in a folder without a scope offers the same thing.

For the next assessment, renew the scope and rebuild the pack. The client's DNS record
stays valid:

```bash
spektri scope renew --scope Acme-Oy/scope.yaml
```

```bash
spektri pack --dir Acme-Oy
```

`spektri pack` also builds a pack from any folder with a `scope.yaml`, for example one
made by `spektri init --dir acme`.

The pack is one zip with the approved scope, the program, `Run Spektri.cmd` (Windows)
and `Run Spektri.command` (macOS), a README for the client and a
`NOTE-FOR-SECURITY-TEAM.txt` that lists the targets, dates, connection rates and the
program's SHA-256 hash. The client unzips it and double-clicks the launcher. Spektri
scans, opens the report and writes `spektri-results-….zip` for the client to send back.
By default that zip replaces host names, IP addresses and people's names with
pseudonyms (`--redact standard` keeps host names). Everything Spektri stores stays in
the pack folder, so deleting the folder removes it all.

Share packs through a file-sharing link: e-mail filters often block zips that contain
programs. `spektri export` makes the same results zip from any stored run.

## Commands

| Command | What it does |
|---|---|
| `spektri start` | Guided mode, also what double-clicking or plain `spektri` runs |
| `spektri init` | Set up scope and asset files in a few questions |
| `spektri scan network` | Probe the TLS, STARTTLS and SSH endpoints in scope |
| `spektri check TARGET` | Probe one in-scope endpoint, for example after a fix |
| `spektri report` | Render a stored run as HTML or JSON (`--audience exec\|tech`, `--redact share`) |
| `spektri export` | Zip a run's reports to send out (host names hidden by default) |
| `spektri new-client` | Prepare a client's signed scope and assessment pack in one step |
| `spektri pack` | Build an assessment pack from a folder with a scope |
| `spektri plan` | Show the migration plan, grouped into waves |
| `spektri accept FINDING` | Record a time-limited risk acceptance (at most a year, with owner and reason) |
| `spektri assets show\|import` | Show asset scores, or convert a CMDB CSV into `assets.yaml` |
| `spektri policy show\|verify\|explain\|import` | Inspect, verify and import signed policy bundles |
| `spektri scope show\|hash\|sign\|renew` | Validate a scope file, print its DNS proof, sign it, or renew its dates |
| `spektri audit show\|verify` | Read the audit log; check its hash chain |
| `spektri purge` | Delete stored runs (`--keep N` or `--all`) |
| `spektri where` | Show where Spektri keeps its data |
| `spektri version` | Show the Spektri and policy versions |

Run any command with `--help` for its options. Data lives in
`~/.local/share/spektri` (or `$XDG_DATA_HOME/spektri`); set `SPEKTRI_HOME` or pass
`--home` to use another directory.

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | An open finding is at or above `--fail-on` (P1 to P4) |
| 2 | Error: bad input, invalid policy, or no endpoint could be scanned |
| 3 | Scope violation: a requested target is not approved by the scope file |

`--fail-on P1` makes Spektri usable as a CI gate.

## Profiles

The `eu-baseline` profile always applies. Add others with `--profile`:

| Profile | Basis |
|---|---|
| `nis2` | NIS2, Commission Implementing Regulation 2024/2690 Annex 9 |
| `dora` | DORA, RTS 2024/1774 (adds the certificate register) |
| `fi-traficom` | Finnish national guidance (Traficom) |
| `cnsa2` | CNSA 2.0 |
| `uk-ncsc` | UK NCSC migration timeline |
| `us-federal` | US federal requirements |
| `precautionary-2026-12` | Stricter planning assumptions after the December 2026 advisories |

Profiles can only tighten the baseline, never relax it. The same holds for local
overrides in `policy.local.yaml`: a rule can be made stricter, never weaker.

## How findings are scored

Each finding gets six factors between 0 and 1:

- **V**, vulnerability: how exposed the algorithm is to a quantum attacker;
- **M**, Mosca exposure: `M = min(1, (x + y) / max(1, z))`, where `x` is how long the
  data must stay confidential (or how long a signature must stay trusted), `y` is the
  migration time, and `z` is the years left until the planning threat year;
- **E**, exposure: internet-facing or internal;
- **U**, upgradability: how hard the component is to change;
- **D**, deadline pressure;
- **C**, asset criticality.

```
Score = round_half_up(100 × V × (0.35·M + 0.20·E + 0.20·U + 0.25·D) × C)
```

Priorities: **P1** for a score of 70 or more, or a hard deadline within 180 days;
**P2** for 40 to 69; **P3** for 20 to 39; **P4** below 20.

Two conventions are fixed in the policy so that results are reproducible:

- `z` counts calendar years (2030 − 2026 = 4).
- The deadline factor `D` compares **whole years remaining**, rounded down, with the
  year buckets, and exact days with the day bucket.

With these, the specification's worked example reproduces exactly: a classical X25519
key exchange on a critical internet-facing service scores **62 (P2)**, and a P-256
intermediate CA scores **74 (P1)** because of the 15 March 2027 distrust date.
`tests/golden/` checks both on every commit.

## The signed policy

Rules, deadlines, profiles, remediations and regulatory mappings live in a YAML policy
bundle (`src/spektri/policy/bundles/`), not in code. Updating the rules does not need a
new release.

Every bundle carries two signatures, and both must verify:

- an Ed25519 signature in minisign format (`.minisig`);
- an ML-DSA-65 signature (`.mldsa65.sig`) with the context string `spektri-policy-v1`.

The public keys are pinned in `src/spektri/policy/keys/keyring.json`. Spektri also
refuses to load a bundle older than the newest one it has seen (rollback protection)
or one past its expiry date.

```bash
spektri policy verify path/to/bundle.yaml
```

```bash
spektri policy import path/to/bundle.yaml
```

> **Development keys.** The bundle in this repository is signed with throwaway
> development keys, and Spektri shows a red warning while they are in use. Before the
> first release, the maintainer generates the real keys offline and re-signs the
> bundles with one command:
>
> ```bash
> python tools/policy_sign.py keygen /path/to/offline/keys
> ```
>
> `keygen` pins the new public keys in `keyring.json`, clears the development flag and
> signs every built-in bundle. Private keys never enter the repository.
> [RELEASING.md](RELEASING.md) has the full steps, and `tools/release_check.py` (run by
> CI on every release tag) fails while the development keys are pinned.

## The lab

`lab/` holds an isolated Docker Compose network with servers that cover each case:
hybrid and classical nginx, an ML-KEM-only server, P-256 and P-384 CAs, RSA-1024 and
SHA-1 certificates, OpenSSH 9.6 and 10, Dropbear, Postfix with STARTTLS and
strongSwan. The network has no route out. See [lab/README.md](lab/README.md) for the
expected result of each service and how to check for egress with tcpdump. The `lab`
workflow builds it, scans it and checks both on GitHub Actions.

## Development

```bash
python3.13 -m venv .venv
.venv/bin/pip install -e ".[dev]"
```

```bash
.venv/bin/ruff check src tests tools lab packaging
```

```bash
.venv/bin/mypy
```

```bash
.venv/bin/pytest
```

The test suite runs every probe against loopback servers started inside the tests, so
it needs no network access and no Docker. It includes golden tests for the worked
example, property tests for the risk engine, fuzz tests for the wire parsers, policy
signature and rollback tests, and safety tests for the scope guard, rate limiter, audit
log and egress. `pytest -m "not slow"` skips the 50-endpoint benchmark.

Some tests need the machine running the tests to have OpenSSL 3.5 or newer (to start
an ML-KEM test server) or Python 3.13 (to read the full chain). They skip elsewhere;
CI runs them in a Debian 13 container.

`python packaging/build.py` builds the standalone program for the machine it runs on
and tests it end to end (after `pip install . -r packaging/requirements.txt`). The
`release` workflow runs it on Windows, macOS and Linux.

`tests/fuzz/fuzz_parsers.py` is an [Atheris](https://github.com/google/atheris)
harness for longer fuzzing runs outside pytest.

Contributions are welcome. Please read [SECURITY.md](SECURITY.md) before reporting a
security problem.

## Roadmap

- **v0.1 (done):** CLI, scope guard, rate limiting, TLS group probing, certificate chain
  checks, SSH KEXINIT, SQLite storage, HTML and JSON reports.
- **v0.2 core (done):** signed YAML policy with dual Ed25519 and ML-DSA-65 signatures,
  the Mosca risk engine, migration waves, profiles and risk acceptances.
- **v0.3:** CBOM (CycloneDX) and SARIF output, code and configuration collectors
  (including IKE/IPsec), an encrypted database, and opt-in signed policy updates.

## Known deviations from the specification

These are deliberate choices or current limits in this build:

- **Storage** uses the standard library's `sqlite3` with file permissions (0600)
  instead of SQLAlchemy with SQLCipher. Encryption at rest is planned for v0.3.
- **ML-DSA-65** signatures are verified with `cryptography` (OpenSSL 3.5 or newer)
  rather than liboqs. If the installed `cryptography` lacks ML-DSA, policy verification
  fails closed.
- **Python 3.12** exposes only the leaf certificate, so chain checks such as the P-256
  CA rule need Python 3.13. On 3.12 the coverage list notes "leaf certificate only".
- **Ubuntu CI** uses OpenSSL 3.0, where the ML-KEM test servers cannot start; those tests
  skip there and run in the OpenSSL 3.5 container job.
- **Egress** is checked in-process (every socket opened during a scan is recorded and
  compared with the approved list) rather than in a separate network namespace. The
  lab README shows the packet-capture check.
- **Standalone builds** are not code-signed yet, so Windows SmartScreen and macOS
  Gatekeeper warn on first start. macOS builds are for Apple silicon only.
- **CBOM and SARIF** output are not in this build (v0.3).
- **DNS proof** also accepts a `spektri-key=ed25519:<key>` record that names the key
  which signed the scope, besides the scope hash the specification describes, so that
  renewing a scope needs no DNS change. Ed25519 is used because an ML-DSA public key does
  not fit in a TXT record.

## Licence

Apache License 2.0. See [LICENSE](LICENSE).
