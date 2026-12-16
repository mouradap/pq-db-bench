#!/usr/bin/env bash
# Create (init) / start / stop the benchmark cluster: Postgres 18 on 127.0.0.1:${PQ_PORT:-55432},
# TLS 1.3 only, self-signed ECDSA P-256 certificate, trust auth (so the numbers isolate TCP + TLS + startup).
set -euo pipefail
cd "$(dirname "$0")/.."
P="$PWD/build/pg18/bin"; D="$PWD/build/data"; C="$PWD/build/certs"; PORT=${PQ_PORT:-55432}
case "${1:-start}" in
  init)
    if [ -f "$D/postgresql.conf" ] && "$P/pg_ctl" -D "$D" status >/dev/null 2>&1; then "$P/pg_ctl" -D "$D" -w stop -m fast >/dev/null; fi
    rm -rf "$D" "$C"; mkdir -p "$C"
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout "$C/server.key" \
      -out "$C/server.crt" -days 3650 -subj /CN=localhost >/dev/null 2>&1
    chmod 600 "$C/server.key"
    "$P/initdb" -D "$D" -U postgres --auth=trust >/dev/null
    cat >> "$D/postgresql.conf" <<EOF
# --- pq-db-bench ---
port = $PORT
listen_addresses = '127.0.0.1'
unix_socket_directories = '/tmp'
max_connections = 200
ssl = on
ssl_cert_file = '$C/server.crt'
ssl_key_file = '$C/server.key'
ssl_min_protocol_version = 'TLSv1.3'
ssl_groups = 'X25519MLKEM768'
EOF
    "$P/pg_ctl" -D "$D" -l "$PWD/build/pg.log" -w start >/dev/null
    echo "cluster up on 127.0.0.1:$PORT" ;;
  start) "$P/pg_ctl" -D "$D" status >/dev/null 2>&1 || "$P/pg_ctl" -D "$D" -l "$PWD/build/pg.log" -w start >/dev/null; echo up ;;
  stop)  "$P/pg_ctl" -D "$D" -w stop -m fast ;;
esac
