"""Record the software/hardware environment to results/raw/env.json."""
from __future__ import annotations

import json
import os
import platform
import re
import subprocess
from datetime import datetime, timezone

from .common import BIN, BUILD, PGBIN, RAW


def out(cmd: list[str]) -> str:
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=30).stdout.strip()
    except Exception as e:  # noqa: BLE001
        return f"unavailable ({e.__class__.__name__})"


def main() -> None:
    import cryptography, matplotlib, numpy, psycopg  # noqa: E401
    cpu = re.search(r"Model name:\s*(.+)", out(["lscpu"]))
    mem = re.search(r"MemTotal:\s*(\d+)", open("/proc/meminfo").read())
    cfg = (BUILD / "postgresql-18.7" / "config.log")
    configure = ""
    if cfg.exists():
        m = re.search(r"^\s*\$ (\./configure.*)$", cfg.read_text(errors="replace"), re.M)
        configure = m.group(1) if m else ""
    env = {
        "date_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "cpu": cpu.group(1).strip() if cpu else platform.processor(),
        "vcpus": os.cpu_count(),
        "ram_gb": round(int(mem.group(1)) / 1024 / 1024, 1) if mem else None,
        "kernel": platform.release(),
        "os": out(["sh", "-c", ". /etc/os-release; echo $PRETTY_NAME"]),
        "virtualisation": out(["systemd-detect-virt"]) or "unknown",
        "loadavg_at_record": open("/proc/loadavg").read().split()[:3],
        "openssl_cli": out(["openssl", "version"]),
        "openssl_lib_kembench": out([str(BIN / "kembench"), "version"]),
        "postgres": out([str(PGBIN / "postgres"), "--version"]),
        "postgres_configure": configure,
        "postgres_linked_libssl": out(["sh", "-c", f"ldd {PGBIN / 'postgres'} | grep -E 'libssl|libcrypto'"]),
        "pgbench": out([str(PGBIN / "pgbench"), "--version"]),
        "gcc": out(["gcc", "--version"]).splitlines()[0] if out(["gcc", "--version"]) else "",
        "tshark": out(["tshark", "--version"]).splitlines()[0],
        "tcpdump": out(["tcpdump", "--version"]).splitlines()[0],
        "python": platform.python_version(),
        "python_packages": {"cryptography": cryptography.__version__, "numpy": numpy.__version__,
                            "matplotlib": matplotlib.__version__, "psycopg": psycopg.__version__},
        "cryptography_bundled_openssl": __import__("cryptography.hazmat.backends.openssl.backend",
                                                    fromlist=["backend"]).backend.openssl_version_text(),
        "netem": "unavailable: kernel built without CONFIG_NET_SCH_NETEM; latency emulated by pqdb/delay_proxy.py",
        "docker": "not used: no Docker on the box; Postgres 18.7 built from source against the system OpenSSL",
    }
    RAW.mkdir(parents=True, exist_ok=True)
    (RAW / "env.json").write_text(json.dumps(env, indent=2) + "\n")
    print(json.dumps(env, indent=2))


if __name__ == "__main__":
    main()
