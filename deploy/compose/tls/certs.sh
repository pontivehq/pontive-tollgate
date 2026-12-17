#!/usr/bin/env bash
# certs.sh makes the TLS example's certificates, in deploy/compose/tls/certs:
# a CA, Tollgate's server certificate for the name tollgate, and Envoy's
# client certificate, each laid out as a cert-manager Secret is, tls.crt,
# tls.key and ca.crt. The CA lasts a year and is kept; the two certificates
# last 30 days, and running it again issues new ones from the same CA,
# which a running Tollgate loads within seconds, with no restart.
#
# For trying TLS out only. The keys are left readable by every user, so the
# containers' own users can read them through the bind mount. In production
# issue certificates from your own CA, such as with cert-manager
# (deploy/kubernetes/tls).
#
#   deploy/compose/tls/certs.sh
set -euo pipefail
umask 022
dir="$(cd "$(dirname "$0")" && pwd)/certs"
mkdir -p "$dir/tollgate" "$dir/envoy"
cd "$dir"

# A config of its own, so LibreSSL and OpenSSL 3 read the same one.
cat >openssl.cnf <<'CNF'
[req]
distinguished_name = dn
[dn]
[ca]
basicConstraints = critical, CA:TRUE
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
[tollgate]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = DNS:tollgate
[envoy]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature
extendedKeyUsage = clientAuth
CNF

if [ ! -f ca.key ]; then
  (umask 077 && openssl ecparam -name prime256v1 -genkey -noout -out ca.key)
  openssl req -x509 -new -key ca.key -sha256 -days 365 -subj "/CN=Tollgate example CA" \
    -config openssl.cnf -extensions ca -out ca.crt
fi

# issue <name>: a new key and certificate in <name>/, written beside the
# old ones, then moved over them.
issue() {
  openssl ecparam -name prime256v1 -genkey -noout -out "$1/tls.key.new"
  openssl req -new -key "$1/tls.key.new" -subj "/CN=$1" -config openssl.cnf -out "$1/tls.csr"
  openssl x509 -req -in "$1/tls.csr" -CA ca.crt -CAkey ca.key -set_serial "0x$(openssl rand -hex 16)" \
    -days 30 -sha256 -extfile openssl.cnf -extensions "$1" -out "$1/tls.crt.new" 2>/dev/null
  rm "$1/tls.csr"
  chmod 0644 "$1/tls.key.new"
  cp ca.crt "$1/ca.crt"
  mv "$1/tls.key.new" "$1/tls.key"
  mv "$1/tls.crt.new" "$1/tls.crt"
}
issue tollgate
issue envoy
echo "$dir: tollgate/ for Tollgate, envoy/ for Envoy, each with the CA in ca.crt"
