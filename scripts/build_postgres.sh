#!/usr/bin/env bash
# Build PostgreSQL 18.7 from source against the system OpenSSL (must be >= 3.5 for ML-KEM TLS groups).
# Installs into build/pg18. Idempotent.
set -euo pipefail
cd "$(dirname "$0")/.."
PGVER=18.7
SHA256=19c2dc7d8520e10532d082b43c36c4d2dcc6cd9e40506c6f598e7338f84bbde7
PREFIX="$PWD/build/pg18"
if [ -x "$PREFIX/bin/postgres" ] && "$PREFIX/bin/postgres" --version | grep -q "$PGVER"; then
  echo "postgres $PGVER already built"; exit 0
fi
openssl version | grep -Eq '^OpenSSL 3\.([5-9]|[1-9][0-9])' || { echo "need OpenSSL >= 3.5, found: $(openssl version)"; exit 1; }
mkdir -p build && cd build
[ -f postgresql-$PGVER.tar.gz ] || curl -fsSLO https://ftp.postgresql.org/pub/source/v$PGVER/postgresql-$PGVER.tar.gz
echo "$SHA256  postgresql-$PGVER.tar.gz" | sha256sum -c -
rm -rf postgresql-$PGVER && tar xzf postgresql-$PGVER.tar.gz && cd postgresql-$PGVER
./configure --prefix="$PREFIX" --with-openssl --without-icu --without-readline > ../configure.log 2>&1
make -j"$(nproc)" world-bin > ../make.log 2>&1
make install-world-bin > ../install.log 2>&1
"$PREFIX/bin/postgres" --version
ldd "$PREFIX/bin/postgres" | grep -E 'libssl|libcrypto'
