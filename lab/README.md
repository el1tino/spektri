# Spektri lab

An isolated Docker Compose network for checking Spektri against real server software.
The network is `internal: true`, so nothing in it can reach the internet, and the scope
file lists only lab addresses.

```bash
docker compose -f lab/docker-compose.yml up -d --build
docker compose -f lab/docker-compose.yml --profile scan run --rm scanner
docker compose -f lab/docker-compose.yml down -v
```

The scanner writes `lab/out/lab-report.html` and `lab/out/lab-report.json`.

> Status: the compose file has not yet been run end to end. The same cases (except
> ML-KEM-only nginx, Dropbear, Postfix and strongSwan) are covered without Docker by
> `tests/integration/`, which runs on every commit. Pin each image by digest before using
> the lab in CI.

## What each service is for and what Spektri should report

| Address | Service | Expected result |
|---|---|---|
| 172.30.0.10 | nginx, OpenSSL 3.5 | X25519MLKEM768 negotiated; no key-exchange finding |
| 172.30.0.11 | nginx, OpenSSL 3.0 | x25519 negotiated; SPK-TLS-KEX-001 |
| 172.30.0.12 | nginx, hybrid groups only | X25519MLKEM768 and SecP256r1MLKEM768 found; no classical group |
| 172.30.0.13 | P-256 intermediate CA | SPK-PKI-001, P1 (hard deadline 15 March 2027) |
| 172.30.0.14 | P-384 intermediate CA | no SPK-PKI-001 |
| 172.30.0.15 | RSA-1024 leaf, TLS 1.0/1.1 | SPK-PKI-004 and SPK-TLS-VER-001 |
| 172.30.0.16 | SHA-1 signed leaf | SPK-PKI-003 |
| 172.30.0.20 | OpenSSH 9.6 | curve25519-sha256 negotiated; SPK-SSH-KEX-001, SPK-LIB-OPENSSH-001 |
| 172.30.0.21 | OpenSSH 10.x | mlkem768x25519-sha256 negotiated; host-key findings only |
| 172.30.0.22 | Dropbear 2020.81 | classical key exchange; SPK-SSH-KEX-001 |
| 172.30.0.30 | Postfix, STARTTLS on 25 | key exchange and chain read after STARTTLS |
| 172.30.0.40 | strongSwan | not probed in v0.1 (IKE arrives with the v0.3 config collector) |

## Checking for egress

The spec asks for proof that Spektri sends nothing outside the scope. In the lab, run the
scanner while capturing on the bridge and confirm every packet goes to a scope address:

```bash
sudo tcpdump -ni "br-$(docker network inspect -f '{{.Id}}' lab_lab | cut -c1-12)" \
  'src host 172.30.0.100 and not dst net 172.30.0.0/24'
```

The capture should stay empty. `tests/integration/test_network_scan.py` checks the same
property in-process on every commit.
