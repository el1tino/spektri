# Spektri lab

An isolated Docker Compose network for checking Spektri against real server software.
The network is `internal: true`, so nothing in it can reach the internet, and the scope
file lists only lab addresses.

```bash
docker compose -f lab/docker-compose.yml up -d --build
```

```bash
mkdir -p lab/out
docker compose -f lab/docker-compose.yml --profile scan run --rm --user "$(id -u):$(id -g)" scanner
```

```bash
python3 lab/check_results.py lab/out/lab-report.json
```

```bash
docker compose -f lab/docker-compose.yml --profile scan down -v
```

The scanner writes `lab/out/lab-report.html` and `lab/out/lab-report.json`; `--user`
makes them yours (on Docker Desktop you can leave it out). `check_results.py` compares
the JSON report with the table below. If the servers have only just started, run
`... run --rm scanner python /lab/wait_ready.py` first.

The `lab` workflow (`.github/workflows/lab.yml`) does all of this on GitHub Actions for
every change to `src/` or `lab/`, and also captures packets to show that nothing leaves
the lab. Base images are pinned by digest in `docker-compose.yml`.

The same cases, except ML-KEM-only nginx, Dropbear, Postfix and strongSwan, are also
covered without Docker by `tests/integration/`, which runs on every commit.

## What each service is for and what Spektri should report

| Address | Service | Expected result |
|---|---|---|
| 172.30.0.10 | nginx, OpenSSL 3.5 | X25519MLKEM768 negotiated; no key-exchange finding |
| 172.30.0.11 | nginx, OpenSSL 3.0 | x25519 negotiated; SPK-TLS-KEX-001 |
| 172.30.0.12 | nginx, hybrid groups only | X25519MLKEM768 and SecP256r1MLKEM768 found; no classical group |
| 172.30.0.13 | P-256 intermediate CA | SPK-PKI-001, P1 (hard deadline 15 March 2027) |
| 172.30.0.14 | P-384 intermediate CA | no SPK-PKI-001 |
| 172.30.0.15 | RSA-1024 leaf, TLS 1.0/1.1 | SPK-PKI-004 and SPK-TLS-VER-001 |
| 172.30.0.16 | leaf signed by the lab root with SHA-1 | SPK-PKI-003 |
| 172.30.0.20 | OpenSSH 9.6 | sntrup761x25519-sha512@openssh.com negotiated (the transitional hybrid); SPK-SSH-KEX-002, SPK-LIB-OPENSSH-001 |
| 172.30.0.21 | OpenSSH 10.x | mlkem768x25519-sha256 negotiated; host-key findings only |
| 172.30.0.22 | Dropbear 2020.81 (Alpine 3.13) | classical key exchange; SPK-SSH-KEX-001 |
| 172.30.0.30 | Postfix, STARTTLS on 25 | key exchange and chain read after STARTTLS |
| 172.30.0.40 | strongSwan | not probed in v0.1 (IKE arrives with the v0.3 config collector) |

## Checking for egress

The spec asks for proof that Spektri sends nothing outside the scope. In the lab, run the
scanner while capturing on the bridge and confirm every packet goes to a scope address:

```bash
sudo tcpdump -ni spektri-lab0 'ip and src host 172.30.0.100 and not dst net 172.30.0.0/24'
```

The capture should stay empty. The `lab` workflow runs the same capture (and checks that
it saw the scanner's traffic at all, so an empty capture means something). `tests/integration/test_network_scan.py` checks the same
property in-process on every commit.
