"""Summaries (results/*.csv, results/tables.md) and figures (plots/*.png) from results/raw/."""
from __future__ import annotations

import csv
import json
from collections import defaultdict

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402

from .common import CONFIGS, LABELS, PLOTS, RAW, RESULTS, SEED  # noqa: E402

B = 2000
rng = np.random.default_rng(SEED)
ORDER = list(CONFIGS)
COLORS = {"no_tls": "#9e9e9e", "pg18_default": "#90caf9", "x25519": "#1e88e5", "x25519mlkem768": "#e53935",
          "mlkem768": "#8e24aa", "hrr_mismatch": "#fb8c00", "x25519mlkem768_direct": "#43a047"}
KEM_ORDER = ["aeskw", "x25519", "rsa3072", "mlkem768", "hybrid"]
KEM_LABEL = {"aeskw": "AES-256-KW\n(symmetric KEK)", "rsa3072": "RSA-3072\nOAEP", "x25519": "X25519\n+HKDF+KW",
             "mlkem768": "ML-KEM-768\n+HKDF+KW", "hybrid": "X25519 +\nML-KEM-768\n+HKDF+KW"}


def read(name):
    with open(RAW / name) as fh:
        return list(csv.DictReader(fh))


def write(name, rows):
    with open(RESULTS / name, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0]))
        w.writeheader()
        w.writerows(rows)


def md_table(header, rows):
    s = "| " + " | ".join(header) + " |\n|" + "|".join("---" for _ in header) + "|\n"
    return s + "".join("| " + " | ".join(str(c) for c in r) + " |\n" for r in rows)


def cluster_boot(groups: dict, stat, b=B):
    """groups: round -> array. Resample rounds with replacement, pool, apply stat. Returns (lo, hi)."""
    keys = list(groups)
    vals = []
    for _ in range(b):
        pick = rng.choice(len(keys), len(keys), replace=True)
        vals.append(stat(np.concatenate([groups[keys[i]] for i in pick])))
    return np.percentile(vals, [2.5, 97.5])


# ---------------------------------------------------------------- connect
def connect():
    rows = read("connect.csv")
    data = defaultdict(lambda: defaultdict(list))   # (path, rtt, config) -> round -> [ms]
    for r in rows:
        data[(r["path"], int(r["rtt_ms"]), r["config"])][int(r["round"])].append(int(r["ns"]) / 1e6)
    out = []
    settings = sorted({(p, t) for p, t, _ in data}, key=lambda x: (x[0] != "direct", x[1]))
    for path, rtt in settings:
        base = {k: np.array(v) for k, v in data[(path, rtt, "x25519")].items()}
        for c in ORDER:
            g = {k: np.array(v) for k, v in data[(path, rtt, c)].items()}
            if not g:
                continue
            allv = np.concatenate(list(g.values()))
            lo, hi = cluster_boot(g, np.median)
            # paired by round (configs are interleaved within each round): delta of pooled medians vs X25519
            keys = sorted(set(g) & set(base))
            deltas = []
            for _ in range(B):
                pick = rng.choice(keys, len(keys), replace=True)
                deltas.append(np.median(np.concatenate([g[k] for k in pick])) -
                              np.median(np.concatenate([base[k] for k in pick])))
            d_lo, d_hi = np.percentile(deltas, [2.5, 97.5])
            d = np.median(allv) - np.median(np.concatenate(list(base.values())))
            out.append(dict(path=path, rtt_ms=rtt, config=c, n=len(allv), rounds=len(g),
                            median_ms=round(float(np.median(allv)), 3), ci95_lo=round(float(lo), 3),
                            ci95_hi=round(float(hi), 3), p95_ms=round(float(np.percentile(allv, 95)), 3),
                            mean_ms=round(float(allv.mean()), 3),
                            delta_vs_x25519_ms=round(float(d), 3), delta_ci95_lo=round(float(d_lo), 3),
                            delta_ci95_hi=round(float(d_hi), 3),
                            rtts=round(float(np.median(allv)) / rtt, 2) if rtt else ""))
    write("summary_connect.csv", out)
    return out, data


# ---------------------------------------------------------------- wire
def wire():
    rows = read("wire.csv")
    by = defaultdict(list)
    for r in rows:
        by[r["config"]].append(r)
    out = []
    for c in ORDER:
        rs = by.get(c, [])
        if not rs:
            continue
        med = lambda k: int(np.median([int(r[k]) for r in rs]))
        out.append(dict(config=c, connections=len(rs), negotiated_group="/".join(sorted({r["negotiated_group"] for r in rs})),
                        client_key_shares=rs[0]["client_key_shares"], client_key_share_bytes=rs[0]["client_key_share_lens"],
                        hello_retry=int(np.median([int(r["hello_retry"]) for r in rs])),
                        client_hello_bytes=rs[0]["client_hello_bytes"], server_hello_bytes=rs[0]["server_hello_bytes"],
                        c2s_payload=med("c2s_payload"), s2c_payload=med("s2c_payload"), total_payload=med("total_payload"),
                        frames=med("frames"), frame_bytes=med("frame_bytes")))
    base = {o["config"]: o["total_payload"] for o in out}
    for o in out:
        o["tls_overhead_vs_no_tls"] = o["total_payload"] - base["no_tls"]
        o["delta_vs_x25519"] = o["total_payload"] - base["x25519"]
    write("summary_wire.csv", out)
    return out


# ---------------------------------------------------------------- pgbench
def pgbench():
    rows = read("pgbench.csv")
    by = defaultdict(list)
    for r in rows:
        by[(r["config"], r["mode"])].append(r)
    out = []
    for (c, m), rs in by.items():
        t = np.array([float(r["tps"]) for r in rs])
        conn = [float(r["conn_ms"]) for r in rs if r["conn_ms"]]
        out.append(dict(config=c, mode=m, reps=len(t), tps_mean=round(t.mean(), 1), tps_min=round(t.min(), 1),
                        tps_max=round(t.max(), 1),
                        avg_connection_ms=round(float(np.mean(conn)), 3) if conn else ""))
    ref = {(o["config"], o["mode"]): o["tps_mean"] for o in out}
    for o in out:
        o["vs_no_tls"] = round(o["tps_mean"] / ref[("no_tls", o["mode"])], 3)
        o["vs_x25519"] = round(o["tps_mean"] / ref[("x25519", o["mode"])], 3)
    out.sort(key=lambda o: (o["mode"], ORDER.index(o["config"])))
    write("summary_pgbench.csv", out)
    return out


# ---------------------------------------------------------------- KEM
def kem():
    micro = defaultdict(list)
    for r in read("kem_micro.csv"):
        micro[(r["scheme"], r["op"])].append(int(r["ns"]) / 1e3)
    ops = []
    for s in KEM_ORDER:
        for op in ("keygen", "wrap", "unwrap"):
            v = np.array(micro[(s, op)])
            meds = [np.median(rng.choice(v, len(v))) for _ in range(500)]
            lo, hi = np.percentile(meds, [2.5, 97.5])
            ops.append(dict(scheme=s, op=op, n=len(v), median_us=round(float(np.median(v)), 2),
                            ci95_lo=round(float(lo), 2), ci95_hi=round(float(hi), 2),
                            p95_us=round(float(np.percentile(v, 95)), 2)))
    write("summary_kem_ops.csv", ops)
    sizes = {r["scheme"]: r for r in read("kem_sizes.csv")}
    rot = defaultdict(list)
    for r in read("kem_rotate.csv"):
        rot[(r["scheme"], r["mode"])].append(int(r["wall_ns"]) / int(r["n"]) / 1e3)  # us per DEK
    modes = sorted({m for _, m in rot}, key=lambda m: m != "1 core")
    rows = []
    for s in KEM_ORDER:
        row = dict(scheme=s, wrapped_bytes=int(sizes[s]["wrapped_bytes"]), pub_raw_bytes=int(sizes[s]["pub_raw_bytes"]),
                   pub_der_bytes=int(sizes[s]["pub_der_bytes"]), priv_der_bytes=int(sizes[s]["priv_der_bytes"]),
                   storage_per_1M_keys_MB=round(int(sizes[s]["wrapped_bytes"]) * 1e6 / 1e6, 1))
        for m in modes:
            v = np.median(rot[(s, m)])
            key = "1core" if m == "1 core" else "allcores"
            row[f"rewrap_us_per_dek_{key}"] = round(float(v), 2)
            row[f"rewrap_1M_seconds_{key}"] = round(float(v), 1)   # 1e6 DEKs * v us = v seconds
        rows.append(row)
    write("summary_kem_rotation.csv", rows)
    return ops, rows, modes


# ---------------------------------------------------------------- plots
def plots(conn, data, wires, pgb, ops, rot, modes):
    PLOTS.mkdir(exist_ok=True)
    plt.rcParams.update({"font.size": 9, "axes.spines.top": False, "axes.spines.right": False})

    # fig1 headline: connection time vs RTT, and bytes per connection
    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 4.6), gridspec_kw={"width_ratios": [1.2, 1]})
    for c in ORDER:
        pts = sorted((o["rtt_ms"], o["median_ms"], o["ci95_lo"], o["ci95_hi"]) for o in conn
                     if o["path"] == "proxy" and o["config"] == c)
        if not pts:
            continue
        x, y, lo, hi = map(np.array, zip(*pts))
        a.errorbar(x, y, yerr=[y - lo, hi - y], marker="o", ms=4, capsize=3, label=LABELS[c], color=COLORS[c],
                   lw=1.4, ls="--" if c in ("pg18_default", "mlkem768") else "-")
    a.set_xlabel("emulated network RTT (ms)")
    a.set_ylabel("connection setup, median (ms)")
    a.set_title("Time to an authenticated Postgres session\n(TCP + TLS 1.3 + startup; trust auth)")
    a.legend(fontsize=7.5, frameon=False, loc="upper left")
    a.annotate("X25519, PG18 default, hybrid PQ and pure PQ\noverlap: 4 round trips each", xy=(80, 327), xytext=(36, 360),
               fontsize=7.5, arrowprops=dict(arrowstyle="->", lw=0.8))
    a.set_xticks(sorted({o["rtt_ms"] for o in conn if o["path"] == "proxy"}))
    ws = [w for w in wires]
    y = np.arange(len(ws))
    a2 = [w["c2s_payload"] for w in ws]
    b2 = [w["s2c_payload"] for w in ws]
    b.barh(y, a2, color="#5c6bc0", label="client -> server")
    b.barh(y, b2, left=a2, color="#ef9a9a", label="server -> client")
    for i, w in enumerate(ws):
        b.text(w["total_payload"] + 60, i, f"{w['total_payload']:,} B", va="center", fontsize=8)
    b.set_yticks(y, [LABELS[w["config"]] for w in ws])
    b.invert_yaxis()
    b.set_xlabel("TCP payload bytes per connection (median)")
    b.set_title("Bytes on the wire per connection")
    b.set_xlim(0, max(w["total_payload"] for w in ws) * 1.25)
    b.legend(fontsize=7.5, frameon=False, loc="upper right")
    fig.tight_layout()
    fig.savefig(PLOTS / "fig1_headline.png", dpi=150)
    plt.close(fig)

    # fig2 loopback distributions
    fig, ax = plt.subplots(figsize=(9, 4))
    cs = [c for c in ORDER if ("direct", 0, c) in data]
    vals = [np.concatenate([np.array(v) for v in data[("direct", 0, c)].values()]) for c in cs]
    bp = ax.boxplot(vals, orientation="horizontal", showfliers=False, whis=(5, 95), patch_artist=True)
    for p, c in zip(bp["boxes"], cs):
        p.set_facecolor(COLORS[c])
        p.set_alpha(0.6)
    ax.set_yticks(range(1, len(cs) + 1), [LABELS[c] for c in cs])
    ax.invert_yaxis()
    ax.set_xlabel("connection setup on loopback (ms); box = IQR, whiskers = p5-p95")
    ax.set_title("Loopback, no added latency: where the CPU cost of the key exchange would show")
    for i, c in enumerate(cs):
        o = next(o for o in conn if o["path"] == "direct" and o["config"] == c)
        ax.text(ax.get_xlim()[1], i + 1, f" med {o['median_ms']:.2f} [{o['ci95_lo']:.2f}-{o['ci95_hi']:.2f}]",
                va="center", fontsize=7.5)
    fig.tight_layout()
    fig.savefig(PLOTS / "fig2_connect_loopback.png", dpi=150)
    plt.close(fig)

    # fig3 pgbench
    fig, axs = plt.subplots(1, 2, figsize=(11, 3.8))
    for ax, mode, title in zip(axs, ("persistent", "reconnect"),
                               ("persistent connections (pgbench -S)", "new connection per transaction (pgbench -S -C)")):
        rs = [o for o in pgb if o["mode"] == mode]
        x = np.arange(len(rs))
        ax.bar(x, [o["tps_mean"] for o in rs], color=[COLORS[o["config"]] for o in rs],
               yerr=[[o["tps_mean"] - o["tps_min"] for o in rs], [o["tps_max"] - o["tps_mean"] for o in rs]], capsize=3)
        for i, o in enumerate(rs):
            ax.text(i, o["tps_mean"], f"{o['tps_mean']:,.0f}\n({o['vs_no_tls']:.2f}x)", ha="center", va="bottom", fontsize=7.5)
        ax.set_xticks(x, [LABELS[o["config"]].replace(" (", "\n(") for o in rs], fontsize=7.5)
        ax.set_ylabel("transactions/s (mean of reps; bars = min-max)")
        ax.set_title(title)
        ax.set_ylim(0, max(o["tps_max"] for o in rs) * 1.25)
    fig.tight_layout()
    fig.savefig(PLOTS / "fig3_pgbench.png", dpi=150)
    plt.close(fig)

    # fig4 KEM op times
    fig, ax = plt.subplots(figsize=(10, 4))
    w = 0.26
    for j, op in enumerate(("keygen", "wrap", "unwrap")):
        v = [next(o for o in ops if o["scheme"] == s and o["op"] == op) for s in KEM_ORDER]
        x = np.arange(len(KEM_ORDER)) + (j - 1) * w
        ax.bar(x, [o["median_us"] for o in v], w, label=op, color=["#90a4ae", "#42a5f5", "#ef5350"][j])
        for xi, o in zip(x, v):
            ax.text(xi, o["median_us"] * 1.1, f"{o['median_us']:,.0f}" if o["median_us"] >= 10 else f"{o['median_us']:.1f}",
                    ha="center", fontsize=6.5, rotation=90)
    ax.set_yscale("log")
    ax.set_xticks(np.arange(len(KEM_ORDER)), [KEM_LABEL[s] for s in KEM_ORDER], fontsize=8)
    ax.set_ylabel("median time per operation (us, log scale)")
    ax.set_title("Wrapping one 256-bit data key: OpenSSL 3.5, one core")
    ax.legend(frameon=False)
    ax.set_ylim(top=ax.get_ylim()[1] * 8)
    fig.tight_layout()
    fig.savefig(PLOTS / "fig4_kem_ops.png", dpi=150)
    plt.close(fig)

    # fig5 rotation + storage
    fig, (a, b) = plt.subplots(1, 2, figsize=(12, 4.2))
    x = np.arange(len(KEM_ORDER))
    keys = [("1core", "1 core")] + [("allcores", m) for m in modes if m != "1 core"]
    for j, (k, lab) in enumerate(keys):
        v = [r[f"rewrap_1M_seconds_{k}"] for r in rot]
        a.bar(x + (j - 0.5) * 0.4, v, 0.4, label=lab, color=["#ef5350", "#ffb74d"][j])
        for xi, vi in zip(x + (j - 0.5) * 0.4, v):
            a.text(xi, vi * 1.1, f"{vi:,.0f}s" if vi >= 10 else f"{vi:.1f}s", ha="center", fontsize=7)
    a.set_yscale("log")
    a.set_xticks(x, [KEM_LABEL[s] for s in KEM_ORDER], fontsize=7)
    a.set_ylabel("seconds to rewrap 1M DEKs (log)")
    a.set_title("KEK rotation: unwrap + rewrap 1M data keys\n(measured per-DEK rate x 1M)")
    a.legend(frameon=False, fontsize=8)
    v = [r["wrapped_bytes"] for r in rot]
    b.bar(x, v, color="#7e57c2")
    for xi, vi in zip(x, v):
        b.text(xi, vi + 15, f"{vi} B\n({vi:,} MB per 1M)", ha="center", fontsize=7)
    b.set_xticks(x, [KEM_LABEL[s] for s in KEM_ORDER], fontsize=7)
    b.set_ylabel("bytes stored per wrapped DEK")
    b.set_title("Storage per wrapped key")
    b.set_ylim(0, max(v) * 1.3)
    fig.tight_layout()
    fig.savefig(PLOTS / "fig5_kem_rotation_storage.png", dpi=150)
    plt.close(fig)


def tables(conn, wires, pgb, ops, rot, modes):
    t = {}
    rows = []
    for o in conn:
        if o["path"] != "direct":
            continue
        rows.append([LABELS[o["config"]], o["n"], f"{o['median_ms']:.2f} [{o['ci95_lo']:.2f}-{o['ci95_hi']:.2f}]",
                     f"{o['p95_ms']:.2f}", f"{o['delta_vs_x25519_ms']:+.3f} [{o['delta_ci95_lo']:+.3f}, {o['delta_ci95_hi']:+.3f}]"])
    t["connect_loopback"] = md_table(["config", "n", "median ms [95% CI]", "p95 ms", "median vs X25519, ms [95% CI]"], rows)
    rtts = sorted({o["rtt_ms"] for o in conn if o["path"] == "proxy"})
    rows = []
    for c in ORDER:
        r = [LABELS[c]]
        for rt in rtts:
            o = next((o for o in conn if o["path"] == "proxy" and o["rtt_ms"] == rt and o["config"] == c), None)
            r.append("" if o is None else f"{o['median_ms']:.1f} (p95 {o['p95_ms']:.1f})" + (f", {o['rtts']} RTT" if rt else ""))
        rows.append(r)
    n_info = {rt: next(o for o in conn if o["path"] == "proxy" and o["rtt_ms"] == rt)["n"] for rt in rtts}
    t["connect_rtt"] = md_table(["config"] + [f"RTT {rt} ms (n={n_info[rt]})" for rt in rtts], rows)
    rows = [[LABELS[w["config"]], w["negotiated_group"], w["client_key_shares"] or "-", w["client_key_share_bytes"] or "-",
             w["client_hello_bytes"] or "-", w["server_hello_bytes"] or "-", "yes" if w["hello_retry"] else "no",
             f"{w['c2s_payload']:,}", f"{w['s2c_payload']:,}", f"{w['total_payload']:,}", f"{w['delta_vs_x25519']:+,}"]
            for w in wires]
    t["wire"] = md_table(["config", "negotiated", "client key shares", "key share bytes", "ClientHello B", "ServerHello B",
                          "HRR", "client->server B", "server->client B", "total B", "vs X25519"], rows)
    rows = []
    for c in ["no_tls", "x25519", "x25519mlkem768", "mlkem768"]:
        p = next((o for o in pgb if o["config"] == c and o["mode"] == "persistent"), None)
        r = next((o for o in pgb if o["config"] == c and o["mode"] == "reconnect"), None)
        if p and r:
            rows.append([LABELS[c], f"{p['tps_mean']:,.0f} ({p['tps_min']:,.0f}-{p['tps_max']:,.0f})", f"{p['vs_x25519']:.3f}",
                         f"{r['tps_mean']:,.0f} ({r['tps_min']:,.0f}-{r['tps_max']:,.0f})", f"{r['vs_x25519']:.3f}",
                         f"{r['avg_connection_ms']}"])
    t["pgbench"] = md_table(["config", "persistent tps (min-max)", "vs X25519", "-C tps (min-max)", "vs X25519",
                             "-C avg connection ms (pgbench)"], rows)
    rows = []
    for s in KEM_ORDER:
        g = {o["op"]: o for o in ops if o["scheme"] == s}
        rr = next(r for r in rot if r["scheme"] == s)
        rows.append([KEM_LABEL[s].replace("\n", " "), f"{g['keygen']['median_us']:,.1f}", f"{g['wrap']['median_us']:,.1f} (p95 {g['wrap']['p95_us']:,.1f})",
                     f"{g['unwrap']['median_us']:,.1f} (p95 {g['unwrap']['p95_us']:,.1f})", rr["pub_raw_bytes"], rr["wrapped_bytes"]])
    t["kem_ops"] = md_table(["scheme", "keygen us", "wrap us", "unwrap us", "public key B (raw)", "wrapped DEK B"], rows)
    rows = []
    allk = [m for m in modes if m != "1 core"]
    for r in rot:
        row = [KEM_LABEL[r["scheme"]].replace("\n", " "), f"{r['rewrap_us_per_dek_1core']:,.1f}",
               f"{r['rewrap_1M_seconds_1core']:,.1f}"]
        if allk:
            row.append(f"{r['rewrap_1M_seconds_allcores']:,.1f}")
        row.append(f"{r['storage_per_1M_keys_MB']:,.0f}")
        rows.append(row)
    hdr = ["scheme", "rewrap us/DEK (1 core)", "1M DEKs, s (1 core)"] + ([f"1M DEKs, s ({allk[0]})"] if allk else []) + \
          ["storage for 1M wrapped DEKs, MB"]
    t["kem_rotation"] = md_table(hdr, rows)
    with open(RESULTS / "tables.md", "w") as fh:
        for k, v in t.items():
            fh.write(f"<!--{k}-->\n{v}\n")
    return t


def fill_readme(t):
    """Replace <!--TABLE:name--> ... <!--/TABLE--> blocks in README.md with the fresh tables."""
    import re
    readme = RESULTS.parent / "README.md"
    if not readme.exists():
        return
    txt = readme.read_text()
    for k, v in t.items():
        txt = re.sub(r"(<!--TABLE:%s-->\n).*?(<!--/TABLE-->)" % k, lambda m: m.group(1) + v + m.group(2), txt, flags=re.S)
    readme.write_text(txt)


def main():
    RESULTS.mkdir(exist_ok=True)
    conn, data = connect()
    wires = wire()
    pgb = pgbench()
    ops, rot, modes = kem()
    plots(conn, data, wires, pgb, ops, rot, modes)
    t = tables(conn, wires, pgb, ops, rot, modes)
    fill_readme(t)
    for k, v in t.items():
        print(f"== {k}\n{v}")
    json.dump({"env": json.load(open(RAW / "env.json"))}, open(RESULTS / "summary_env.json", "w"), indent=2)


if __name__ == "__main__":
    main()
