"""Runnable demo: per-table data keys in Postgres, wrapped with post-quantum ML-KEM-768.

  * one random AES-256 data encryption key (DEK) per table encrypts the sensitive column with AES-256-GCM
    (associated data = table name + row id, so ciphertexts can't be swapped between rows);
  * the DEK is stored in Postgres only in wrapped form: ML-KEM-768 encapsulation to the key-encryption key (KEK)
    public key -> HKDF-SHA256 -> AES-256 key wrap (RFC 3394);
  * the KEK private key never touches the database (here it's a local file standing in for a KMS/HSM);
  * KEK rotation rewraps one small key per table and leaves every encrypted row untouched.

Run:  make demo    (needs the benchmark cluster from 'make cluster' running on 127.0.0.1:55432)
"""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import psycopg
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import mlkem
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap, aes_key_wrap

PORT = int(os.environ.get("PQ_PORT", "55432"))
DSN = f"host=127.0.0.1 port={PORT} user=postgres dbname=postgres sslmode=disable"
ROWS = int(os.environ.get("DEMO_ROWS", "10000"))
INFO = b"pq-db-bench table DEK v1"


def kek_from_secret(secret: bytes, kem_ct: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=kem_ct, info=INFO).derive(secret)


def wrap_dek(kek_pub: mlkem.MLKEM768PublicKey, dek: bytes) -> tuple[bytes, bytes]:
    secret, kem_ct = kek_pub.encapsulate()
    return kem_ct, aes_key_wrap(kek_from_secret(secret, kem_ct), dek)


def unwrap_dek(kek_priv: mlkem.MLKEM768PrivateKey, kem_ct: bytes, wrapped: bytes) -> bytes:
    return aes_key_unwrap(kek_from_secret(kek_priv.decapsulate(kem_ct), kem_ct), wrapped)


def main() -> None:
    rng_names = ["Ana", "Bruno", "Carla", "Diego", "Elisa", "Felipe", "Gabi", "Hugo"]
    kek_v1 = mlkem.MLKEM768PrivateKey.generate()     # stand-in for a KMS/HSM-held key
    with psycopg.connect(DSN, autocommit=True) as db:
        db.execute("DROP SCHEMA IF EXISTS demo CASCADE; CREATE SCHEMA demo")
        db.execute("""CREATE TABLE demo.table_keys (
                        table_name text PRIMARY KEY, kek_id text NOT NULL,
                        kem_ciphertext bytea NOT NULL, wrapped_dek bytea NOT NULL)""")
        db.execute("""CREATE TABLE demo.customers (
                        id bigint PRIMARY KEY, name text NOT NULL, email_enc bytea NOT NULL)""")

        # 1. create the table's DEK and store it wrapped
        dek = AESGCM.generate_key(bit_length=256)
        kem_ct, wrapped = wrap_dek(kek_v1.public_key(), dek)
        db.execute("INSERT INTO demo.table_keys VALUES ('demo.customers', 'kek-v1', %s, %s)", (kem_ct, wrapped))
        print(f"wrapped DEK stored: kem_ciphertext {len(kem_ct)} B + wrapped_dek {len(wrapped)} B")

        # 2. encrypt rows client-side and insert
        aead = AESGCM(dek)
        t0 = time.perf_counter()
        rows = []
        for i in range(ROWS):
            email = f"{rng_names[i % 8].lower()}.{i}@example.com".encode()
            nonce = os.urandom(12)
            rows.append((i, rng_names[i % 8], nonce + aead.encrypt(nonce, email, f"demo.customers:{i}".encode())))
        with db.cursor() as cur:
            cur.executemany("INSERT INTO demo.customers VALUES (%s, %s, %s)", rows)
        print(f"encrypted + inserted {ROWS} rows in {time.perf_counter() - t0:.2f} s")
        print("what the database sees:", db.execute(
            "SELECT id, name, encode(substr(email_enc, 1, 16), 'hex') || '...' FROM demo.customers ORDER BY id LIMIT 2").fetchall())

        # 3. read path: fetch the wrapped DEK, unwrap with the KEK private key, decrypt
        def read(kek: mlkem.MLKEM768PrivateKey, ids: list[int]) -> list[str]:
            kct, wd = db.execute("SELECT kem_ciphertext, wrapped_dek FROM demo.table_keys "
                                 "WHERE table_name = 'demo.customers'").fetchone()
            a = AESGCM(unwrap_dek(kek, kct, wd))
            out = []
            for rid, blob in db.execute("SELECT id, email_enc FROM demo.customers WHERE id = ANY(%s) ORDER BY id", (ids,)):
                out.append(a.decrypt(blob[:12], blob[12:], f"demo.customers:{rid}".encode()).decode())
            return out
        print("decrypted with kek-v1:", read(kek_v1, [0, 1, 7]))

        # 4. tamper check: moving a ciphertext to another row must fail (AAD binds row id)
        db.execute("UPDATE demo.customers SET email_enc = (SELECT email_enc FROM demo.customers WHERE id = 0) WHERE id = 1")
        try:
            read(kek_v1, [1])
            print("tamper check: NOT detected (unexpected)")
            sys.exit(1)
        except Exception as e:  # cryptography raises InvalidTag
            print(f"tamper check: swapped ciphertext rejected ({type(e).__name__})")

        # 5. rotate the KEK: rewrap the DEK only; no row is re-encrypted
        kek_v2 = mlkem.MLKEM768PrivateKey.generate()
        t0 = time.perf_counter()
        kct, wd = db.execute("SELECT kem_ciphertext, wrapped_dek FROM demo.table_keys WHERE table_name='demo.customers'").fetchone()
        new_ct, new_wd = wrap_dek(kek_v2.public_key(), unwrap_dek(kek_v1, kct, wd))
        db.execute("UPDATE demo.table_keys SET kek_id='kek-v2', kem_ciphertext=%s, wrapped_dek=%s "
                   "WHERE table_name='demo.customers'", (new_ct, new_wd))
        print(f"KEK rotated v1 -> v2 in {1e3 * (time.perf_counter() - t0):.2f} ms ({ROWS} rows untouched)")
        print("decrypted with kek-v2:", read(kek_v2, [0, 7]))
        try:
            read(kek_v1, [0])
            print("old KEK still works (unexpected)")
            sys.exit(1)
        except Exception as e:
            print(f"old KEK after rotation: rejected ({type(e).__name__})")
        size = db.execute("SELECT pg_total_relation_size('demo.table_keys'), pg_total_relation_size('demo.customers')").fetchone()
        print(f"on-disk size: table_keys {size[0]} B, customers {size[1]} B")
        db.execute("DROP SCHEMA demo CASCADE")


if __name__ == "__main__":
    main()
