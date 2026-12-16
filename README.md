# pq-db-bench — what does it cost to make your database quantum-safe?

> **One-line answer.** On Postgres 18 with OpenSSL 3.5, post-quantum TLS costs **~2.3 KB more per connection and ~0.3 ms of CPU per handshake**, and nothing measurable after the handshake. A misconfigured key share costs a full extra round trip, which is worse than anything the post-quantum part costs. Post-quantum key wrapping is **faster than RSA-3072**, but each wrapped key is **~1.1 KB** instead of 72–384 B.

A personal, reproducible benchmark that runs on CPU, locally, with no cloud, and follows up on [neuralese-bench](https://github.com/mouradap/neuralese-bench). It asks:

> If you switch a database's key exchange and key wrapping to post-quantum algorithms, what do you pay in **connection latency, bytes on the wire, throughput, key-rotation time and storage**?

**Why only those two places?** Data at rest under AES-256 is already in fair shape: Grover's algorithm at best halves a symmetric key's effective strength (AES-256 → ~128-bit), and NIST notes that practical Grover attacks are likely to bring little advantage ([NIST PQC FAQ](https://csrc.nist.gov/Projects/post-quantum-cryptography/faqs)). The exposure is elsewhere:
1. **Data in transit** (client ↔ DB, replication, backups to object storage). Today's TLS key exchange (X25519/ECDHE) is broken by Shor's algorithm, so traffic recorded now can be decrypted once a large quantum computer exists ("harvest now, decrypt later").
2. **Key wrapping.** When data keys are wrapped with RSA or elliptic-curve public keys, Shor breaks the wrap and with it every data key.

Part 1 measures fix #1 (TLS key exchange in Postgres) and Part 3 measures fix #2 (envelope encryption). Everything comes from one command (`make all`, ≈ 16 min on this box). The full run behind every number below took 15 min 48 s.

## TL;DR (this machine: 8 vCPU Intel Xeon VM, Postgres 18.7, OpenSSL 3.5.10)

- **Postgres 18 can do post-quantum TLS with one setting.** `ssl_groups = 'X25519MLKEM768'` negotiates the hybrid group (verified with `openssl s_client` and in packet captures). **The default (`X25519:prime256v1`) is not quantum-safe**, even with an OpenSSL 3.5 client. The client still sends a 1,216-byte hybrid key share, and the server throws it away and picks X25519.
- **Handshake CPU (loopback, n = 3,000 per config).** The median connection setup (TCP + TLS 1.3 + startup + trust auth) is 3.07 ms for classic X25519 and 3.34 ms for hybrid X25519MLKEM768, **+0.27 ms [95% CI 0.23–0.31]**. Pure ML-KEM-768 adds +0.07 ms [0.04–0.11]. Turning TLS on at all costs 1.24 ms over no TLS.
- **Over a WAN the hybrid cost disappears into the RTT.** At 20 ms and 80 ms emulated RTT, classic and hybrid both take 4 round trips: 87.4 vs 88.0 ms and 327.5 vs 327.8 ms.
- **The two things that do change latency have nothing to do with quantum.** A key-share mismatch (HelloRetryRequest) adds a full round trip (+21 ms at 20 ms RTT, +82 ms at 80 ms). `sslnegotiation=direct` (PG 17+) saves one (−21 ms and −81 ms).
- **Bytes on the wire.** A full connection goes from 1,793 B (classic) to 4,057 B (hybrid), **+2,264 B**. The key shares alone are 1,216 B from the client and 1,120 B from the server, against 32 B each for X25519.
- **Throughput (pgbench -S, 8 clients).** With persistent connections, hybrid runs at 0.998× classic, i.e. no difference. With `-C` (a new connection per transaction), it runs at **0.906×** (978 vs 1,079 tps). For comparison, TLS itself costs 1.62× in `-C` mode.
- **Key wrapping (one core, OpenSSL 3.5).** ML-KEM-768 wraps a data key in 36 µs and unwraps it in 54 µs. X25519 takes 79/45 µs, RSA-3072 OAEP 48/870 µs, and hybrid X25519 + ML-KEM 108/89 µs.
- **Rotating 1M data keys** (unwrap + rewrap, measured rate × 1M) takes ML-KEM **91 s on one core, 12 s on 8 processes**. RSA-3072 takes 940 s and 125 s, X25519 125 s and 16 s.
- **Storage is the real price of post-quantum wrapping.** A wrapped key is **1,128 B** with ML-KEM, against 72 B (X25519), 384 B (RSA-3072) or 40 B (AES key wrap). That is 1.1 GB per million keys, so post-quantum wrapping fits per-table or per-partition keys, not per-row keys.

![headline](plots/fig1_headline.png)

## Facts verified before measuring

| claim | status | source |
|---|---|---|
| OpenSSL 3.5 supports ML-KEM, and its default TLS groups/key shares prefer the hybrid X25519MLKEM768 | yes ("Support for PQC algorithms (ML-KEM, ML-DSA and SLH-DSA)"; "default TLS keyshares have been changed to offer X25519MLKEM768 and X25519") | [OpenSSL 3.5 release notes](https://openssl-library.org/news/openssl-3.5-notes/) |
| The box's OpenSSL lists `X25519MLKEM768`, `MLKEM768`, `SecP256r1MLKEM768` as TLS 1.3 groups | yes, `openssl list -tls1_3 -tls-groups` on 3.5.10 | local |
| Postgres 18 has a setting for TLS groups | yes, **`ssl_groups`** (renamed from `ssl_ecdh_curve`, now takes a colon-separated list). Default `X25519:prime256v1`. Server-side only, set in `postgresql.conf` | [PG 18 docs: ssl_groups](https://www.postgresql.org/docs/18/runtime-config-connection.html#GUC-SSL-GROUPS), [PG 18 release notes](https://www.postgresql.org/docs/18/release-18.html) |
| libpq has no TLS-groups option | correct. The client side is set here through an `OPENSSL_CONF` file with `Groups = ...`, which libpq loads (proved by the captures) | [libpq connection parameters](https://www.postgresql.org/docs/18/libpq-connect.html) |
| `sslnegotiation=direct` skips the SSLRequest round trip | yes, since PG 17 ("requires one fewer round trip") | [libpq sslnegotiation](https://www.postgresql.org/docs/18/libpq-connect.html#LIBPQ-CONNECT-SSLNEGOTIATION) |
| X25519MLKEM768 is the standard hybrid group, code point 4588 (0x11EC) | yes, RFC 10024 | [RFC 10024 (datatracker)](https://datatracker.ietf.org/doc/draft-ietf-tls-ecdhe-mlkem/) |
| ML-KEM-768 sizes: public key 1,184 B, ciphertext 1,088 B | yes, matches FIPS 203 and the measured sizes below | [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) |

## Method

### Part 1: Postgres TLS, classic vs post-quantum

**Server.** PostgreSQL **18.7 built from source** (`scripts/build_postgres.sh`, SHA-256 checked) against the system **OpenSSL 3.5.10**. There's no Docker on this box, and the Debian packages only ship Postgres 17, so a native build was the cleanest way to get PG 18 on OpenSSL ≥ 3.5. One cluster on `127.0.0.1:55432` uses TLS 1.3 only, a self-signed ECDSA P-256 certificate and **trust auth**. Trust auth keeps SCRAM's fixed cost out of the numbers, so they isolate TCP + TLS + startup. Between configurations only `ssl_groups` changes, through a reload (SIGHUP), and every switch is checked with `SHOW ssl_groups` from a new backend.

**Configurations** (`pqdb/common.py`). The client groups are set with `OPENSSL_CONF`, and `*` marks the groups the client sends a key share for.

| config | server `ssl_groups` | client groups | what it represents |
|---|---|---|---|
| `no_tls` | – | sslmode=disable | baseline |
| `pg18_default` | `X25519:prime256v1` | OpenSSL 3.5 default | what you get out of the box |
| `x25519` | `X25519` | `X25519` | classic ECDHE |
| `x25519mlkem768` | `X25519MLKEM768` | `X25519MLKEM768` | hybrid PQ (what browsers and CDNs deploy) |
| `mlkem768` | `MLKEM768` | `MLKEM768` | pure PQ |
| `hrr_mismatch` | `X25519MLKEM768` | `*X25519:X25519MLKEM768` | client guesses X25519 → HelloRetryRequest |
| `x25519mlkem768_direct` | `X25519MLKEM768` | `X25519MLKEM768` + `sslnegotiation=direct` | hybrid PQ without the SSLRequest round trip |

**Which group was actually negotiated** comes from two independent checks, and both are in [`evidence/`](evidence/):
1. `openssl s_client -starttls postgres` against each server setting prints `Negotiated TLS1.3 group: X25519MLKEM768` / `MLKEM768`, or `Peer Temp Key: X25519` for the classic ones ([`evidence/s_client_negotiation.txt`](evidence/s_client_negotiation.txt)).
2. `tcpdump` on loopback plus `tshark` decode every benchmark client's ClientHello/ServerHello. The tables below show the key-share group and length per connection ([`evidence/tshark_handshakes.txt`](evidence/tshark_handshakes.txt), raw in `results/raw/wire.csv`). Postgres itself doesn't expose the group: `pg_stat_ssl` shows protocol and cipher only.

**Connection-setup time** (`src/connbench.c`). A C program times `PQconnectdb()` until `CONNECTION_OK`, which covers TCP connect, SSLRequest, the TLS 1.3 handshake, startup and auth, with `PQfinish` outside the timed part. Using C keeps Python overhead out of a ~3 ms measurement. Configs are **interleaved in a fresh random order each round** so drift hits all of them equally, and each config gets 3 warm-up connections per round. Loopback runs 20 rounds × 150 connections per config, so n = 3,000.

**Network latency.** `tc netem` isn't available because this kernel is built without `CONFIG_NET_SCH_NETEM`. The closest sound substitute is a userspace TCP proxy (`pqdb/delay_proxy.py`) that delays every chunk by RTT/2 in each direction, keeps order without serialising chunks behind each other, and charges the TCP handshake RTT explicitly. It emulates **latency only**, with no loss, jitter or bandwidth limit. The proxy runs at 0 / 20 / 80 ms RTT (n = 300 / 150 / 100 per config). The 0 ms proxy run shows the proxy's own overhead, about 0.3–0.5 ms over direct loopback.

**Bytes on the wire.** For 50 connections per config, the TCP payload is counted per direction for the whole connection (SSLRequest, handshake, startup, auth, terminate), along with ClientHello/ServerHello sizes and key-share lengths.

**Throughput.** `pgbench -S` (select-only, scale 10, 8 clients, 4 threads, 15 s) runs with persistent connections and with `-C`, a new connection per transaction, which is where handshake cost shows. Four configs × two modes × 3 reps run in random order.

**Statistics.** Medians and p95 are pooled over all connections. 95% CIs come from a **cluster bootstrap over rounds** (2,000 resamples), and differences versus X25519 are **paired by round**, because configs are interleaved within each round. pgbench reports the mean and min–max of 3 reps.

### Part 3: envelope encryption, key wrapping

A 256-bit AES data key (DEK) is wrapped for a recipient key-encryption key (KEK) in five ways (`src/kembench.c`):

| scheme | wrap | stored per wrapped DEK |
|---|---|---|
| `aeskw` | AES-256 key wrap (RFC 3394) under a symmetric KEK, which is what a cloud KMS does internally | 40 B |
| `rsa3072` | RSA-3072 OAEP (SHA-256) | 384 B |
| `x25519` | ephemeral X25519 ECDH → HKDF-SHA256 → AES-256-KW (classic ECIES-style baseline) | 32 + 40 B |
| `mlkem768` | ML-KEM-768 encapsulate → HKDF-SHA256 → AES-256-KW (post-quantum) | 1,088 + 40 B |
| `hybrid` | X25519 + ML-KEM-768, both secrets → HKDF → AES-256-KW | 32 + 1,088 + 40 B |

The benchmark is a **C program on the system OpenSSL 3.5.10 EVP API**, the same library Postgres uses for TLS. All schemes go through one library and one code path with no interpreter overhead, and OpenSSL's ML-KEM is the mainstream, maintained implementation. Using liboqs-python would have meant adding a second crypto library and timing through Python. The demo uses Python `cryptography` 51 (its wheel bundles OpenSSL 4.1.1), which has ML-KEM built in. Every unwrap is checked against the original DEK. Each op is timed individually on one pinned core: 5,000 wrap/unwrap pairs per scheme after 50 warm-ups, 500 keygens (50 for RSA). Times include OpenSSL's per-call context setup, as in real code.

**Rotation scenario.** One loop re-wraps N stored DEKs (unwrap with the old KEK, wrap with the new one), with N = 20,000 (2,000 for RSA), 3 reps. It runs once on one core, then as 8 concurrent processes on 8 vCPUs, reporting the slowest process's loop time. Seconds for 1M DEKs = measured µs per DEK × 10⁶, i.e. **linear extrapolation** of a measured rate.

**Demo** (`demo/envelope_demo.py`, output in [`results/demo_output.txt`](results/demo_output.txt)). Each table gets an AES-256-GCM DEK, with AAD = table + row id. The DEK is stored in `demo.table_keys` only in wrapped form (ML-KEM-768 → HKDF → AES-KW). 10,000 rows are encrypted client-side. The demo then shows a tamper check (a ciphertext moved to another row is rejected) and a KEK rotation that rewraps one key and leaves every row untouched, after which the old KEK no longer decrypts.

### Hardware and environment (`results/raw/env.json`)

- One cloud VM/container: Intel Xeon, **8 vCPUs, 15.6 GB RAM**, Linux 6.12, Debian 13. CPU only, shared host.
- PostgreSQL 18.7 (source build, `--with-openssl`), OpenSSL 3.5.10 (system), gcc 14.2, tshark 4.4.19, tcpdump 4.99.5, Python 3.13.5, cryptography 51.0.1, numpy 2.5.5, matplotlib 3.11.2, psycopg 3.3.10.
- Client and server run on the same machine over loopback.

## Results

### 1a. Connection setup on loopback (CPU cost of the handshake)

<!--TABLE:connect_loopback-->
| config | n | median ms [95% CI] | p95 ms | median vs X25519, ms [95% CI] |
|---|---|---|---|---|
| no TLS | 3000 | 1.82 [1.81-1.85] | 2.41 | -1.242 [-1.275, -1.210] |
| PG18 default (X25519) | 3000 | 3.17 [3.15-3.20] | 3.86 | +0.106 [+0.075, +0.139] |
| X25519 (classic) | 3000 | 3.07 [3.04-3.09] | 3.79 | +0.000 [+0.000, +0.000] |
| X25519MLKEM768 (hybrid PQ) | 3000 | 3.34 [3.31-3.36] | 4.12 | +0.273 [+0.229, +0.311] |
| MLKEM768 (pure PQ) | 3000 | 3.14 [3.11-3.17] | 3.98 | +0.073 [+0.037, +0.107] |
| hybrid PQ via HelloRetryRequest | 3000 | 3.44 [3.40-3.48] | 4.25 | +0.373 [+0.322, +0.419] |
| hybrid PQ + direct TLS negotiation | 3000 | 3.09 [3.07-3.11] | 3.88 | +0.021 [-0.013, +0.060] |
<!--/TABLE-->

![loopback](plots/fig2_connect_loopback.png)

### 1b. Connection setup with emulated network latency (median, ms; "RTT" = median / RTT)

<!--TABLE:connect_rtt-->
| config | RTT 0 ms (n=300) | RTT 20 ms (n=150) | RTT 80 ms (n=100) |
|---|---|---|---|
| no TLS | 2.1 (p95 2.5) | 44.4 (p95 45.0), 2.22 RTT | 163.6 (p95 164.7), 2.05 RTT |
| PG18 default (X25519) | 3.6 (p95 4.1) | 87.7 (p95 89.0), 4.38 RTT | 327.7 (p95 329.3), 4.1 RTT |
| X25519 (classic) | 3.5 (p95 4.4) | 87.4 (p95 88.3), 4.37 RTT | 327.5 (p95 329.3), 4.09 RTT |
| X25519MLKEM768 (hybrid PQ) | 3.8 (p95 4.6) | 88.0 (p95 89.1), 4.4 RTT | 327.8 (p95 329.4), 4.1 RTT |
| MLKEM768 (pure PQ) | 3.6 (p95 4.6) | 87.7 (p95 88.8), 4.38 RTT | 327.7 (p95 329.1), 4.1 RTT |
| hybrid PQ via HelloRetryRequest | 4.0 (p95 4.9) | 108.6 (p95 109.7), 5.43 RTT | 409.3 (p95 411.5), 5.12 RTT |
| hybrid PQ + direct TLS negotiation | 3.5 (p95 4.4) | 66.8 (p95 68.0), 3.34 RTT | 246.7 (p95 248.7), 3.08 RTT |
<!--/TABLE-->

Every TLS config without a mismatch takes 4 round trips: TCP, SSLRequest, the 1-RTT TLS 1.3 handshake, and startup/auth. No TLS takes 2. HRR adds one round trip and direct negotiation removes one. At 20 ms and up, the four "4-RTT" configs fall within ~0.6 ms of each other.

### 1c. Bytes on the wire per connection (median of 50 connections; TCP payload)

<!--TABLE:wire-->
| config | negotiated | client key shares | key share bytes | ClientHello B | ServerHello B | HRR | client->server B | server->client B | total B | vs X25519 |
|---|---|---|---|---|---|---|---|---|---|---|
| no TLS | - | - | - | - | - | no | 46 | 454 | 500 | -1,293 |
| PG18 default (X25519) | x25519 | X25519MLKEM768+x25519 | 1216+32 | 1541 | 118 | no | 1,752 | 1,275 | 3,027 | +1,234 |
| X25519 (classic) | x25519 | x25519 | 32 | 307 | 118 | no | 518 | 1,275 | 1,793 | +0 |
| X25519MLKEM768 (hybrid PQ) | X25519MLKEM768 | X25519MLKEM768 | 1216 | 1483 | 1206 | no | 1,694 | 2,363 | 4,057 | +2,264 |
| MLKEM768 (pure PQ) | MLKEM768 | MLKEM768 | 1184 | 1451 | 1174 | no | 1,662 | 2,331 | 3,993 | +2,200 |
| hybrid PQ via HelloRetryRequest | X25519MLKEM768 | x25519 | 32 | 309+1493 | 84+1206 | yes | 2,022 | 2,456 | 4,478 | +2,685 |
| hybrid PQ + direct TLS negotiation | X25519MLKEM768 | X25519MLKEM768 | 1216 | 1483 | 1206 | no | 1,686 | 2,362 | 4,048 | +2,255 |
<!--/TABLE-->

### 1d. Throughput (pgbench -S, scale 10, 8 clients)

<!--TABLE:pgbench-->
| config | persistent tps (min-max) | vs X25519 | -C tps (min-max) | vs X25519 | -C avg connection ms (pgbench) |
|---|---|---|---|---|---|
| no TLS | 145,219 (144,252-146,380) | 1.294 | 1,747 (1,714-1,786) | 1.619 | 2.258 |
| X25519 (classic) | 112,231 (111,204-113,323) | 1.000 | 1,079 (1,075-1,084) | 1.000 | 3.675 |
| X25519MLKEM768 (hybrid PQ) | 111,957 (110,786-112,677) | 0.998 | 978 (923-1,008) | 0.906 | 4.065 |
| MLKEM768 (pure PQ) | 110,586 (109,391-111,994) | 0.985 | 1,022 (957-1,058) | 0.947 | 3.888 |
<!--/TABLE-->

![pgbench](plots/fig3_pgbench.png)

### 3a. Key wrapping, one core (median µs; 5,000 ops, 500 keygens, 50 for RSA)

<!--TABLE:kem_ops-->
| scheme | keygen us | wrap us | unwrap us | public key B (raw) | wrapped DEK B |
|---|---|---|---|---|---|
| AES-256-KW (symmetric KEK) | 0.4 | 3.9 (p95 3.9) | 6.5 (p95 6.6) | 32 | 40 |
| X25519 +HKDF+KW | 37.6 | 79.0 (p95 113.2) | 44.9 (p95 57.8) | 32 | 72 |
| RSA-3072 OAEP | 157,619.7 | 47.6 (p95 55.8) | 869.7 (p95 1,165.3) | 384 | 384 |
| ML-KEM-768 +HKDF+KW | 43.3 | 36.1 (p95 49.2) | 53.7 (p95 77.1) | 1184 | 1128 |
| X25519 + ML-KEM-768 +HKDF+KW | 81.2 | 108.3 (p95 114.8) | 89.3 (p95 92.2) | 1216 | 1160 |
<!--/TABLE-->

![kem](plots/fig4_kem_ops.png)

### 3b. Key rotation and storage

<!--TABLE:kem_rotation-->
| scheme | rewrap us/DEK (1 core) | 1M DEKs, s (1 core) | 1M DEKs, s (8 processes) | storage for 1M wrapped DEKs, MB |
|---|---|---|---|---|
| AES-256-KW (symmetric KEK) | 10.4 | 10.4 | 1.4 | 40 |
| X25519 +HKDF+KW | 125.1 | 125.1 | 16.3 | 72 |
| RSA-3072 OAEP | 939.6 | 939.7 | 125.3 | 384 |
| ML-KEM-768 +HKDF+KW | 91.0 | 91.0 | 12.2 | 1,128 |
| X25519 + ML-KEM-768 +HKDF+KW | 201.8 | 201.8 | 26.4 | 1,160 |
<!--/TABLE-->

![rotation](plots/fig5_kem_rotation_storage.png)

## What this means for a data engineer

1. **Turn it on in Postgres 18 if your libpq clients run OpenSSL 3.5+.** Set `ssl_groups = 'X25519MLKEM768'` and reload, and an OpenSSL 3.5 client with default settings negotiates the hybrid group with no client change (`pq_default_client` in the evidence). The default `X25519:prime256v1` is **not** quantum-safe.
2. **Know what a fallback list does.** `ssl_groups = 'X25519MLKEM768:X25519'` keeps old clients working, but a client that only sends an X25519 key share **silently gets classical X25519** with no retry (checked in the evidence, not benchmarked). If you need a guarantee, use the PQ group alone, and an old client will then fail loudly.
3. **The cost is bytes and a fraction of a millisecond, paid only at connect time.** Pooled or long-lived connections (PgBouncer, app pools, replication streams) see nothing. Workloads that open a connection per job, like serverless functions or some ETL tools, pay ~0.3 ms of CPU and ~2.3 KB per connection, which is noise next to a single WAN round trip.
4. **Round trips matter more than algorithms.** A key-share mismatch costs a full RTT (HelloRetryRequest), and `sslnegotiation=direct` saves one. Over a WAN, either one moves latency 35–270× more than going post-quantum did here (±21–82 ms vs +0.3–0.6 ms).
5. **Check where you actually wrap keys with public-key crypto.** Envelope encryption under a cloud KMS **symmetric** key is already AES-256 all the way down. The exposure is in RSA/ECC-wrapped keys: asymmetric KMS keys, client-side encryption, PGP-encrypted exports and backups. ML-KEM is *faster* than RSA-3072 there (unwrap 54 vs 870 µs), and rotating 1M keys takes about 1.5 min on one core.
6. **Size your keys to the storage cost.** A post-quantum wrapped key is ~1.1 KB, so keep a DEK per table, partition or file rather than per row. One per row would cost 1.1 GB per million rows just for keys. Hybrid (X25519 + ML-KEM) costs 32 B more and roughly twice the CPU, and it hedges against a flaw in either algorithm.

## Limitations (read these)

- **One machine, a shared cloud VM, client and server on the same box.** CPU numbers (~0.3 ms per handshake, µs per wrap) depend on the CPU. This Xeon's X25519 is relatively slow (~40–80 µs per op), which makes ML-KEM look relatively fast. Other agents could run on the same host. Interleaving the configs protects the comparisons but not the absolute numbers.
- **No Docker.** Postgres runs natively from a source build, so there's no container overhead, and no claim is made about containerised deployments.
- **Latency is emulated in userspace, not with netem.** The proxy adds ~0.3–0.5 ms at "0 ms" and models latency only, with no loss, jitter, bandwidth limit, TCP slow start or MTU effects. On a real 1,500-byte-MTU link, the ~1.5 KB hybrid ClientHello spans two TCP segments. That fits in the initial congestion window, so it shouldn't add a round trip, but it wasn't measured. Loopback has a 64 KB MTU.
- **Trust auth.** SCRAM-SHA-256 adds a fixed cost to every config, so the *relative* PQ overhead in production is smaller than shown.
- **Certificates stay classical (ECDSA P-256).** Only the key exchange, which is what harvest-now-decrypt-later attacks, was made post-quantum. Post-quantum authentication (ML-DSA certificates) is out of scope and would add several KB per handshake.
- **Streaming replication and pg_basebackup over TLS were not measured.** They use the same server TLS configuration, the group only affects the handshake, and bulk data is encrypted with the same AES-GCM in every config.
- **pgbench -S at scale 10 is an in-memory read workload** with 3 reps per cell. Persistent-mode differences of ±2% are within rep-to-rep noise.
- **Rotation times for 1M keys are extrapolated** linearly from 20,000 measured DEKs (2,000 for RSA). The parallel number is 8 processes on 8 vCPUs and excludes process start-up and key setup. RSA keygen time varies a lot by nature (median of only 50).
- **The demo** uses Python `cryptography`, which bundles OpenSSL 4.1.1, a different build from the benchmarks. It's a correctness demo, not a timing source.

## Reproduce

```bash
git clone https://github.com/mouradap/pq-db-bench
cd pq-db-bench
make all          # ≈ 16 min: deps, Postgres 18.7 build, cluster, evidence, wire, connect, pgbench, kem, analyze, demo
```

Needs Linux with **OpenSSL ≥ 3.5** (`libssl-dev`), `gcc`, `make`, `bison`, `flex`, `zlib1g-dev`, `curl`, Python ≥ 3.10, `tcpdump` and `tshark`, and **sudo for `tcpdump` on loopback** (only `make wire` needs it). Tested on Debian 13 (trixie), which ships OpenSSL 3.5.

- `make quick` runs a ~2-minute smoke test. It overwrites `results/raw`, so run `make all` afterwards.
- Single steps are available as `make evidence | wire | connect | pgbench | kem | analyze | demo`.
- `make stop` stops the cluster and `make clean` removes the cluster, certificates, captures and binaries.
- The cluster listens on `127.0.0.1:55432`, the proxy on `:55433`, and the port can be changed with `PQ_PORT`.
- `make analyze` rebuilds every CSV and figure from `results/raw/` and refills the tables in this README.

## Layout

```
src/connbench.c        libpq connection-setup timer         src/kembench.c   key-wrapping benchmark (OpenSSL 3.5 EVP)
pqdb/common.py         configs, paths, ssl_groups switching pqdb/delay_proxy.py  userspace latency emulator (netem substitute)
pqdb/tls_bench.py      evidence / wire / connect / pgbench   pqdb/kem.py      runs kembench (micro, sizes, rotation)
pqdb/analyze.py        stats, figures, README tables         pqdb/env.py      writes results/raw/env.json
demo/envelope_demo.py  per-table DEKs in Postgres wrapped with ML-KEM-768
scripts/               build_postgres.sh (PG 18.7 from source), cluster.sh (init/start/stop)
evidence/              s_client and tshark proof of the negotiated group
results/               raw/*.csv + env.json, summary_*.csv, tables.md, demo_output.txt
plots/                 fig1_headline, fig2_connect_loopback, fig3_pgbench, fig4_kem_ops, fig5_kem_rotation_storage
```

## License

MIT — see `LICENSE`.
