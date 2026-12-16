"""Part 1: Postgres 18 TLS, classic vs post-quantum key exchange.

Sub-commands (all write to results/raw/ or evidence/):
  evidence   openssl s_client -starttls postgres per config -> which group the server negotiates
  wire       tcpdump + tshark per config -> bytes on the wire per connection, ClientHello/ServerHello sizes,
             key-share groups, HelloRetryRequests
  connect    connection-establishment time (C libpq client), loopback and through the delay proxy
  pgbench    pgbench -S throughput with persistent connections and with -C (new connection per transaction)
"""
from __future__ import annotations

import argparse
import csv
import json
import random
import re
import signal
import subprocess
import sys
import time
from collections import defaultdict

from .common import (BIN, CONFIGS, DIRECT, EVIDENCE, GROUP_NAMES, PGBIN, PORT, PROXY_PORT, RAW, ROOT, SEED,
                     client_conf, client_env, conninfo, set_server_groups, use_config)

TLS_CONFIGS = [c for c in CONFIGS if c != "no_tls"]


def sh(cmd, **kw):
    return subprocess.run(cmd, check=True, capture_output=True, text=True, **kw)


# ---------------------------------------------------------------- evidence (s_client)
def evidence() -> None:
    EVIDENCE.mkdir(exist_ok=True)
    out = ["# openssl s_client -starttls postgres, one block per configuration", ""]
    for name in [c for c in TLS_CONFIGS if c not in DIRECT] + ["pq_default_client"]:
        cfg = name if name != "pq_default_client" else "x25519mlkem768"
        use_config(cfg)
        server_groups = CONFIGS[cfg][0]
        client_groups = CONFIGS[cfg][1] if name != "pq_default_client" else None
        cmd = ["openssl", "s_client", "-starttls", "postgres", "-connect", f"127.0.0.1:{PORT}", "-msg"]
        if client_groups:
            cmd += ["-groups", client_groups]
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=30)
        txt = r.stdout + r.stderr
        keep = [l for l in txt.splitlines()
                if re.search(r"Negotiated TLS1.3 group|Server Temp Key|Peer Temp Key|^New, |ClientHello|ServerHello|alert", l)]
        out += [f"## {name}", f"server ssl_groups = '{server_groups}'",
                f"client -groups = {client_groups or '(OpenSSL 3.5 default)'}", "$ " + " ".join(cmd)]
        out += keep + [""]
    # fallback list: what a server with a PQ-first list plus a classic fallback gives different clients
    set_server_groups("X25519MLKEM768:X25519")
    for client_groups in [None, "X25519", "X25519:X25519MLKEM768"]:
        cmd = ["openssl", "s_client", "-starttls", "postgres", "-connect", f"127.0.0.1:{PORT}", "-msg"]
        if client_groups:
            cmd += ["-groups", client_groups]
        r = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=30)
        keep = [l for l in (r.stdout + r.stderr).splitlines()
                if re.search(r"Negotiated TLS1.3 group|Peer Temp Key|ClientHello|ServerHello", l)]
        out += ["## fallback list (not benchmarked)", "server ssl_groups = 'X25519MLKEM768:X25519'",
                f"client -groups = {client_groups or '(OpenSSL 3.5 default)'}", "$ " + " ".join(cmd)] + keep + [""]
    # Postgres side: what the server itself reports for a TLS session
    use_config("x25519mlkem768")
    env = client_env("x25519mlkem768")
    r = sh([str(PGBIN / "psql"), "-Atc",
            "select version(), current_setting('ssl_groups'), s.ssl, s.version, s.cipher, s.bits "
            "from pg_stat_ssl s where s.pid = pg_backend_pid()"], env=env)
    out += ["## server view (pg_stat_ssl; Postgres does not expose the key-exchange group)", r.stdout.strip(), ""]
    (EVIDENCE / "s_client_negotiation.txt").write_text("\n".join(out))
    print("\n".join(l for l in out if "Negotiated" in l or l.startswith("##")))


# ---------------------------------------------------------------- wire bytes (tcpdump + tshark)
TSHARK_FIELDS = ["tcp.stream", "tcp.srcport", "tcp.len", "frame.len", "tls.handshake.type", "tls.handshake.length",
                 "tls.handshake.extensions_key_share_group", "tls.handshake.extensions_key_share_key_exchange_length",
                 "tls.handshake.extensions_key_share_selected_group"]


def wire(n: int) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    pcapdir = ROOT / "build" / "pcap"
    pcapdir.mkdir(parents=True, exist_ok=True)
    rows = []
    for name in CONFIGS:
        use_config(name)
        pcap = pcapdir / f"{name}.pcap"
        subprocess.run(["sudo", "rm", "-f", str(pcap)])
        cap = subprocess.Popen(["sudo", "tcpdump", "-i", "lo", "-U", "-s", "0", "-w", str(pcap), f"tcp port {PORT}"],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        time.sleep(1.5)
        sh([str(BIN / "connbench"), conninfo(name), str(n), "0"], env=client_env(name))
        time.sleep(1.0)
        subprocess.run(["sudo", "pkill", "-INT", "-f", f"tcpdump -i lo -U -s 0 -w {pcap}"])
        cap.wait(timeout=10)
        subprocess.run(["sudo", "chmod", "644", str(pcap)])
        r = sh(["tshark", "-r", str(pcap), "-d", f"tcp.port=={PORT},{'tls' if name in DIRECT else 'pgsql'}",
                "-T", "fields", "-E", "separator=|"]
               + sum([["-e", f] for f in TSHARK_FIELDS], []))
        per = defaultdict(lambda: dict(c2s=0, s2c=0, frames=0, frame_bytes=0, ch=[], sh=[], ks_c="", ks_len_c="",
                                       ks_s="", hrr=0))
        for line in r.stdout.splitlines():
            f = dict(zip(TSHARK_FIELDS, line.split("|")))
            st = per[f["tcp.stream"]]
            st["frames"] += 1
            st["frame_bytes"] += int(f["frame.len"] or 0)
            to_server = f["tcp.srcport"] != str(PORT)
            st["c2s" if to_server else "s2c"] += int(f["tcp.len"] or 0)
            types = f["tls.handshake.type"].split(",") if f["tls.handshake.type"] else []
            lens = f["tls.handshake.length"].split(",") if f["tls.handshake.length"] else []
            for t, l in zip(types, lens):
                if t == "1":
                    st["ch"].append(int(l))
                    if not st["ks_c"]:
                        st["ks_c"] = f["tls.handshake.extensions_key_share_group"]
                        st["ks_len_c"] = f["tls.handshake.extensions_key_share_key_exchange_length"]
                elif t == "2":
                    st["sh"].append(int(l))
                    if f["tls.handshake.extensions_key_share_selected_group"]:
                        st["hrr"] += 1   # a HelloRetryRequest carries selected_group instead of a key share
                    if f["tls.handshake.extensions_key_share_group"]:
                        st["ks_s"] = f["tls.handshake.extensions_key_share_group"]
        for sid, st in per.items():
            gname = lambda codes: "+".join(GROUP_NAMES.get(c, c) for c in codes.split(",") if c)
            rows.append(dict(config=name, stream=sid, c2s_payload=st["c2s"], s2c_payload=st["s2c"],
                             total_payload=st["c2s"] + st["s2c"], frames=st["frames"], frame_bytes=st["frame_bytes"],
                             client_hello_bytes="+".join(map(str, st["ch"])), server_hello_bytes="+".join(map(str, st["sh"])),
                             client_key_shares=gname(st["ks_c"]), client_key_share_lens=st["ks_len_c"].replace(",", "+"),
                             negotiated_group=gname(st["ks_s"]) if st["ks_s"] else "-", hello_retry=st["hrr"]))
        neg = sorted({r["negotiated_group"] for r in rows if r["config"] == name})
        print(f"{name:16s} streams={len(per)} negotiated={neg}")
    with open(RAW / "wire.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)
    # human-readable evidence: one tshark line per handshake message of the first stream per config
    ev = ["# tshark view of the first connection of each config (pcaps in build/pcap/, regenerated by 'make wire')",
          "# fields (;-separated): stream ; handshake type (1=ClientHello, 2=ServerHello or HRR) ; length ; key_share group(s) ; "
          "key_exchange length(s) ; HRR selected_group", "# group codes: " + json.dumps(GROUP_NAMES), ""]
    for name in CONFIGS:
        r = sh(["tshark", "-r", str(pcapdir / f"{name}.pcap"), "-d", f"tcp.port=={PORT},{'tls' if name in DIRECT else 'pgsql'}",
                "-Y", "tcp.stream==0 && tls.handshake", "-T", "fields", "-E", "separator=;",
                "-e", "tcp.stream", "-e", "tls.handshake.type", "-e", "tls.handshake.length",
                "-e", "tls.handshake.extensions_key_share_group",
                "-e", "tls.handshake.extensions_key_share_key_exchange_length",
                "-e", "tls.handshake.extensions_key_share_selected_group"])
        ev += [f"## {name}", r.stdout.strip() or "(no TLS handshake: plaintext connection)", ""]
    (EVIDENCE / "tshark_handshakes.txt").write_text("\n".join(ev))


# ---------------------------------------------------------------- connection time
def start_proxy(rtt_ms: float) -> subprocess.Popen:
    p = subprocess.Popen([sys.executable, "-m", "pqdb.delay_proxy", "--listen", str(PROXY_PORT), "--target", str(PORT),
                          "--rtt-ms", str(rtt_ms)], cwd=ROOT, stdout=subprocess.PIPE,
                         stderr=subprocess.DEVNULL, text=True)
    p.stdout.readline()
    return p


def connect(plan: list[tuple[str, int, int, int]], configs: list[str]) -> None:
    """plan: list of (path, rtt_ms, rounds, n_per_round); path = 'direct' or 'proxy'."""
    RAW.mkdir(parents=True, exist_ok=True)
    rng = random.Random(SEED)
    out = RAW / "connect.csv"
    with open(out, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["path", "rtt_ms", "round", "config", "i", "ns"])
        for path, rtt, rounds, n in plan:
            proxy = start_proxy(rtt) if path == "proxy" else None
            port = PROXY_PORT if proxy else PORT
            try:
                t0 = time.time()
                for rnd in range(rounds):
                    order = configs[:]
                    rng.shuffle(order)   # interleave configs so drift hits all of them equally
                    for name in order:
                        use_config(name)
                        r = sh([str(BIN / "connbench"), conninfo(name, port), str(n), "3"], env=client_env(name, port))
                        for i, v in enumerate(r.stdout.split()):
                            w.writerow([path, rtt, rnd, name, i, v])
                    fh.flush()
                print(f"connect {path} rtt={rtt}ms rounds={rounds} n={n}: {time.time() - t0:.0f}s", flush=True)
            finally:
                if proxy:
                    proxy.send_signal(signal.SIGTERM)
                    proxy.wait()


# ---------------------------------------------------------------- pgbench
PGB_RE = {"tps": re.compile(r"tps = ([\d.]+) \((?:without initial connection time|including reconnection times)\)"),
          "lat_ms": re.compile(r"latency average = ([\d.]+) ms"),
          "conn_ms": re.compile(r"average connection time = ([\d.]+) ms"),
          "tx": re.compile(r"number of transactions actually processed: (\d+)")}


def pgbench(configs: list[str], reps: int, seconds: int, clients: int, threads: int, scale: int) -> None:
    RAW.mkdir(parents=True, exist_ok=True)
    env0 = client_env("no_tls")
    sh([str(PGBIN / "pgbench"), "-i", "-q", "-s", str(scale)], env=env0)
    rng = random.Random(SEED + 1)
    rows = []
    jobs = [(c, m) for c in configs for m in ("persistent", "reconnect")]
    for rep in range(reps):
        rng.shuffle(jobs)
        for name, mode in jobs:
            use_config(name)
            cmd = [str(PGBIN / "pgbench"), "-n", "-S", "-c", str(clients), "-j", str(threads), "-T", str(seconds)]
            if mode == "reconnect":
                cmd.append("-C")
            r = sh(cmd, env=client_env(name))
            row = dict(rep=rep, config=name, mode=mode)
            for k, rx in PGB_RE.items():
                m = rx.search(r.stdout)
                row[k] = float(m.group(1)) if m else ""
            rows.append(row)
            print(f"pgbench rep={rep} {name:15s} {mode:10s} tps={row['tps']}", flush=True)
    with open(RAW / "pgbench.csv", "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["evidence", "wire", "connect", "pgbench"])
    ap.add_argument("--quick", action="store_true", help="tiny run for smoke-testing")
    a = ap.parse_args()
    q = a.quick
    if a.cmd == "evidence":
        evidence()
    elif a.cmd == "wire":
        wire(5 if q else 50)
    elif a.cmd == "connect":
        allc = list(CONFIGS)
        plan = [("direct", 0, 2 if q else 20, 20 if q else 150),
                ("proxy", 0, 1 if q else 5, 10 if q else 60),
                ("proxy", 20, 1 if q else 5, 5 if q else 30),
                ("proxy", 80, 1 if q else 5, 3 if q else 20)]
        connect(plan, allc)
    elif a.cmd == "pgbench":
        pgbench(["no_tls", "x25519", "x25519mlkem768", "mlkem768"], reps=1 if q else 3, seconds=3 if q else 15,
                clients=8, threads=4, scale=10)
