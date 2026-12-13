#!/usr/bin/env bash
# Writes three self-signed demo certificates (public part only) into <dir>: expiring in 10 days, in 200 days, and already expired.
# Needs openssl. The throwaway private keys live in a temp folder that is deleted on exit.
set -euo pipefail
out=${1:?usage: make-certs.sh <dir>}
mkdir -p "$out"
tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/db"; : > "$tmp/db/index"; echo 01 > "$tmp/db/serial"
cat > "$tmp/ca.cnf" <<CNF
[ca]
default_ca=c
[c]
database=$tmp/db/index
new_certs_dir=$tmp/db
serial=$tmp/db/serial
default_md=sha256
policy=p
unique_subject=no
[p]
commonName=supplied
CNF
fmt() { date -u -d "$1" +%Y%m%d%H%M%SZ; }
make() { # name, start offset, end offset
  openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=$1.example.test" -keyout "$tmp/$1.key" -out "$tmp/$1.csr" 2>/dev/null
  openssl ca -batch -selfsign -config "$tmp/ca.cnf" -keyfile "$tmp/$1.key" -in "$tmp/$1.csr" \
    -startdate "$(fmt "$2")" -enddate "$(fmt "$3")" -notext -out "$out/$1.pem" 2>/dev/null
}
make api "-20 days" "+10 days"
make www "-100 days" "+200 days"
make legacy "-400 days" "-12 days"
