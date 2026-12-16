<!--connect_loopback-->
| config | n | median ms [95% CI] | p95 ms | median vs X25519, ms [95% CI] |
|---|---|---|---|---|
| no TLS | 3000 | 1.82 [1.81-1.85] | 2.41 | -1.242 [-1.275, -1.210] |
| PG18 default (X25519) | 3000 | 3.17 [3.15-3.20] | 3.86 | +0.106 [+0.075, +0.139] |
| X25519 (classic) | 3000 | 3.07 [3.04-3.09] | 3.79 | +0.000 [+0.000, +0.000] |
| X25519MLKEM768 (hybrid PQ) | 3000 | 3.34 [3.31-3.36] | 4.12 | +0.273 [+0.229, +0.311] |
| MLKEM768 (pure PQ) | 3000 | 3.14 [3.11-3.17] | 3.98 | +0.073 [+0.037, +0.107] |
| hybrid PQ via HelloRetryRequest | 3000 | 3.44 [3.40-3.48] | 4.25 | +0.373 [+0.322, +0.419] |
| hybrid PQ + direct TLS negotiation | 3000 | 3.09 [3.07-3.11] | 3.88 | +0.021 [-0.013, +0.060] |

<!--connect_rtt-->
| config | RTT 0 ms (n=300) | RTT 20 ms (n=150) | RTT 80 ms (n=100) |
|---|---|---|---|
| no TLS | 2.1 (p95 2.5) | 44.4 (p95 45.0), 2.22 RTT | 163.6 (p95 164.7), 2.05 RTT |
| PG18 default (X25519) | 3.6 (p95 4.1) | 87.7 (p95 89.0), 4.38 RTT | 327.7 (p95 329.3), 4.1 RTT |
| X25519 (classic) | 3.5 (p95 4.4) | 87.4 (p95 88.3), 4.37 RTT | 327.5 (p95 329.3), 4.09 RTT |
| X25519MLKEM768 (hybrid PQ) | 3.8 (p95 4.6) | 88.0 (p95 89.1), 4.4 RTT | 327.8 (p95 329.4), 4.1 RTT |
| MLKEM768 (pure PQ) | 3.6 (p95 4.6) | 87.7 (p95 88.8), 4.38 RTT | 327.7 (p95 329.1), 4.1 RTT |
| hybrid PQ via HelloRetryRequest | 4.0 (p95 4.9) | 108.6 (p95 109.7), 5.43 RTT | 409.3 (p95 411.5), 5.12 RTT |
| hybrid PQ + direct TLS negotiation | 3.5 (p95 4.4) | 66.8 (p95 68.0), 3.34 RTT | 246.7 (p95 248.7), 3.08 RTT |

<!--wire-->
| config | negotiated | client key shares | key share bytes | ClientHello B | ServerHello B | HRR | client->server B | server->client B | total B | vs X25519 |
|---|---|---|---|---|---|---|---|---|---|---|
| no TLS | - | - | - | - | - | no | 46 | 454 | 500 | -1,293 |
| PG18 default (X25519) | x25519 | X25519MLKEM768+x25519 | 1216+32 | 1541 | 118 | no | 1,752 | 1,275 | 3,027 | +1,234 |
| X25519 (classic) | x25519 | x25519 | 32 | 307 | 118 | no | 518 | 1,275 | 1,793 | +0 |
| X25519MLKEM768 (hybrid PQ) | X25519MLKEM768 | X25519MLKEM768 | 1216 | 1483 | 1206 | no | 1,694 | 2,363 | 4,057 | +2,264 |
| MLKEM768 (pure PQ) | MLKEM768 | MLKEM768 | 1184 | 1451 | 1174 | no | 1,662 | 2,331 | 3,993 | +2,200 |
| hybrid PQ via HelloRetryRequest | X25519MLKEM768 | x25519 | 32 | 309+1493 | 84+1206 | yes | 2,022 | 2,456 | 4,478 | +2,685 |
| hybrid PQ + direct TLS negotiation | X25519MLKEM768 | X25519MLKEM768 | 1216 | 1483 | 1206 | no | 1,686 | 2,362 | 4,048 | +2,255 |

<!--pgbench-->
| config | persistent tps (min-max) | vs X25519 | -C tps (min-max) | vs X25519 | -C avg connection ms (pgbench) |
|---|---|---|---|---|---|
| no TLS | 145,219 (144,252-146,380) | 1.294 | 1,747 (1,714-1,786) | 1.619 | 2.258 |
| X25519 (classic) | 112,231 (111,204-113,323) | 1.000 | 1,079 (1,075-1,084) | 1.000 | 3.675 |
| X25519MLKEM768 (hybrid PQ) | 111,957 (110,786-112,677) | 0.998 | 978 (923-1,008) | 0.906 | 4.065 |
| MLKEM768 (pure PQ) | 110,586 (109,391-111,994) | 0.985 | 1,022 (957-1,058) | 0.947 | 3.888 |

<!--kem_ops-->
| scheme | keygen us | wrap us | unwrap us | public key B (raw) | wrapped DEK B |
|---|---|---|---|---|---|
| AES-256-KW (symmetric KEK) | 0.4 | 3.9 (p95 3.9) | 6.5 (p95 6.6) | 32 | 40 |
| X25519 +HKDF+KW | 37.6 | 79.0 (p95 113.2) | 44.9 (p95 57.8) | 32 | 72 |
| RSA-3072 OAEP | 157,619.7 | 47.6 (p95 55.8) | 869.7 (p95 1,165.3) | 384 | 384 |
| ML-KEM-768 +HKDF+KW | 43.3 | 36.1 (p95 49.2) | 53.7 (p95 77.1) | 1184 | 1128 |
| X25519 + ML-KEM-768 +HKDF+KW | 81.2 | 108.3 (p95 114.8) | 89.3 (p95 92.2) | 1216 | 1160 |

<!--kem_rotation-->
| scheme | rewrap us/DEK (1 core) | 1M DEKs, s (1 core) | 1M DEKs, s (8 processes) | storage for 1M wrapped DEKs, MB |
|---|---|---|---|---|
| AES-256-KW (symmetric KEK) | 10.4 | 10.4 | 1.4 | 40 |
| X25519 +HKDF+KW | 125.1 | 125.1 | 16.3 | 72 |
| RSA-3072 OAEP | 939.6 | 939.7 | 125.3 | 384 |
| ML-KEM-768 +HKDF+KW | 91.0 | 91.0 | 12.2 | 1,128 |
| X25519 + ML-KEM-768 +HKDF+KW | 201.8 | 201.8 | 26.4 | 1,160 |

