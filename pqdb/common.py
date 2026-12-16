"""Shared paths, TLS configurations and Postgres server control."""
from __future__ import annotations

import os
import subprocess
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD = ROOT / "build"
PGBIN = BUILD / "pg18" / "bin"
DATA = BUILD / "data"
CERTS = BUILD / "certs"
CONF = ROOT / "conf"
RAW = ROOT / "results" / "raw"
RESULTS = ROOT / "results"
PLOTS = ROOT / "plots"
EVIDENCE = ROOT / "evidence"
BIN = ROOT / "bin"

HOST = "127.0.0.1"
PORT = int(os.environ.get("PQ_PORT", "55432"))
PROXY_PORT = PORT + 1
SEED = 20261216

# name -> (server ssl_groups, client OpenSSL Groups or None for OpenSSL 3.5 built-in defaults, sslmode)
# Client groups are set through an OPENSSL_CONF file (libpq has no TLS-groups option; it loads the OpenSSL config).
# A '*' prefix marks the groups the client sends a key share for (OpenSSL 3.5 group-list syntax).
CONFIGS: dict[str, tuple[str, str | None, str]] = {
    "no_tls":         ("X25519MLKEM768", None, "disable"),
    "pg18_default":   ("X25519:prime256v1", None, "require"),   # Postgres 18 default ssl_groups + OpenSSL 3.5 default client
    "x25519":         ("X25519", "X25519", "require"),           # classic ECDHE
    "x25519mlkem768": ("X25519MLKEM768", "X25519MLKEM768", "require"),  # hybrid PQ (what Chrome/Cloudflare use)
    "mlkem768":       ("MLKEM768", "MLKEM768", "require"),       # pure PQ
    "hrr_mismatch":   ("X25519MLKEM768", "*X25519:X25519MLKEM768", "require"),  # client guesses X25519 -> HelloRetryRequest
    "x25519mlkem768_direct": ("X25519MLKEM768", "X25519MLKEM768", "require"),  # hybrid PQ + sslnegotiation=direct (PG17+)
}
# configs that skip the SSLRequest round trip (libpq sslnegotiation=direct, TLS with ALPN "postgresql" right away)
DIRECT = {"x25519mlkem768_direct"}
LABELS = {
    "no_tls": "no TLS",
    "pg18_default": "PG18 default (X25519)",
    "x25519": "X25519 (classic)",
    "x25519mlkem768": "X25519MLKEM768 (hybrid PQ)",
    "mlkem768": "MLKEM768 (pure PQ)",
    "hrr_mismatch": "hybrid PQ via HelloRetryRequest",
    "x25519mlkem768_direct": "hybrid PQ + direct TLS negotiation",
}
# IANA TLS supported-group code points (as printed by tshark)
GROUP_NAMES = {"29": "x25519", "23": "secp256r1", "513": "MLKEM768", "4588": "X25519MLKEM768", "4587": "SecP256r1MLKEM768"}


def client_conf(name: str) -> Path | None:
    groups = CONFIGS[name][1]
    if groups is None:
        return None
    CONF.mkdir(exist_ok=True)
    p = CONF / f"openssl_client_{name}.cnf"
    p.write_text(
        "# OpenSSL client config used via OPENSSL_CONF for the '%s' run\n"
        "openssl_conf = openssl_init\n[openssl_init]\nssl_conf = ssl_sect\n"
        "[ssl_sect]\nsystem_default = system_default_sect\n"
        "[system_default_sect]\nGroups = %s\n" % (name, groups))
    return p


def client_env(name: str, port: int = PORT) -> dict:
    env = {k: v for k, v in os.environ.items() if not k.startswith("PG") and k != "OPENSSL_CONF"}
    conf = client_conf(name)
    if conf is not None:
        env["OPENSSL_CONF"] = str(conf)
    env.update(PGHOST=HOST, PGPORT=str(port), PGUSER="postgres", PGDATABASE="postgres",
               PGSSLMODE=CONFIGS[name][2])
    if name in DIRECT:
        env["PGSSLNEGOTIATION"] = "direct"
    return env


def conninfo(name: str, port: int = PORT) -> str:
    ci = f"host={HOST} port={port} user=postgres dbname=postgres sslmode={CONFIGS[name][2]}"
    return ci + (" sslnegotiation=direct" if name in DIRECT else "")


def psql(sql: str) -> str:
    out = subprocess.run([str(PGBIN / "psql"), "-h", "/tmp", "-p", str(PORT), "-U", "postgres", "-Atc", sql],
                         check=True, capture_output=True, text=True)
    return out.stdout.strip()


_current: str | None = None


def set_server_groups(groups: str) -> None:
    """Rewrite ssl_groups in postgresql.conf, SIGHUP the postmaster and check that new backends see it."""
    global _current
    if groups == _current:
        return
    conf = DATA / "postgresql.conf"
    lines = [l for l in conf.read_text().splitlines() if not l.startswith("ssl_groups")]
    lines.append(f"ssl_groups = '{groups}'")
    conf.write_text("\n".join(lines) + "\n")
    subprocess.run([str(PGBIN / "pg_ctl"), "-D", str(DATA), "reload"], check=True, capture_output=True)
    for _ in range(50):
        time.sleep(0.1)
        if psql("show ssl_groups") == groups:
            _current = groups
            return
    raise RuntimeError(f"server did not pick up ssl_groups={groups}")


def use_config(name: str) -> None:
    set_server_groups(CONFIGS[name][0])
