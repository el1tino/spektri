#!/bin/sh
# Builds the lab PKI into /pki (a Docker volume). Test keys only; they never leave the lab.
#   p256/   root (P-384) -> intermediate with a P-256 key -> leaf      (Chrome distrust case)
#   p384/   root (P-384) -> intermediate with a P-384 key -> leaf      (the alternative)
#   rsa1024/ self-contained chain with an RSA-1024 leaf                (classically weak)
#   sha1/   leaf signed by the root with SHA-1                         (legacy signature hash)
set -eu
OUT=/pki
[ -f "$OUT/.done" ] && exit 0
mkdir -p "$OUT"
cd "$OUT"

ext() { # $1 = file, $2 = SAN list
  printf 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=%s\n' "$2" > "$1"
}
ca_ext() {
  printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\nsubjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n' > "$1"
}

# Root CA (P-384), shared by the p256 and p384 chains.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-384 -nodes -days 3650 \
  -subj "/O=Spektri Lab/CN=Spektri Lab Root" -keyout root.key -out root.pem \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

chain() { # $1 = dir, $2 = intermediate curve, $3 = hostname
  mkdir -p "$1"
  openssl req -newkey ec -pkeyopt "ec_paramgen_curve:$2" -nodes \
    -subj "/O=Spektri Lab/CN=Spektri Lab Intermediate $2" -keyout "$1/int.key" -out "$1/int.csr"
  ca_ext "$1/int.ext"
  openssl x509 -req -in "$1/int.csr" -CA root.pem -CAkey root.key -CAcreateserial -days 1825 \
    -extfile "$1/int.ext" -out "$1/int.pem"
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$3" \
    -keyout "$1/leaf.key" -out "$1/leaf.csr"
  ext "$1/leaf.ext" "DNS:$3"
  openssl x509 -req -in "$1/leaf.csr" -CA "$1/int.pem" -CAkey "$1/int.key" -CAcreateserial \
    -days 90 -extfile "$1/leaf.ext" -out "$1/leaf.pem"
  cat "$1/leaf.pem" "$1/int.pem" > "$1/chain.pem"
}
chain p256 P-256 p256-ca.lab
chain p384 P-384 p384-ca.lab
cp p384/chain.pem server-chain.pem
cp p384/leaf.key server.key

mkdir -p rsa1024 sha1
openssl req -x509 -newkey rsa:1024 -nodes -days 365 -subj "/CN=rsa1024.lab" \
  -keyout rsa1024/leaf.key -out rsa1024/chain.pem -addext "subjectAltName=DNS:rsa1024.lab"
# Issued by the root, not self-signed: clients never check a self-signature, so Spektri
# ignores the hash on one, and a self-signed SHA-1 certificate would prove nothing.
openssl req -newkey rsa:2048 -nodes -subj "/CN=sha1.lab" -keyout sha1/leaf.key -out sha1/leaf.csr
ext sha1/leaf.ext "DNS:sha1.lab"
openssl x509 -req -in sha1/leaf.csr -CA root.pem -CAkey root.key -CAcreateserial -days 365 \
  -sha1 -extfile sha1/leaf.ext -out sha1/chain.pem

chmod -R go-rwx "$OUT"
chmod -R a+rX "$OUT"   # nginx workers read the (test-only) keys
touch "$OUT/.done"
