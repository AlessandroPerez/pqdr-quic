# PQ TLS over QUIC: the open questions

## amplification

Reflection factor: bytes the silent client received in 11 s over the bytes of its first flight (median of 5 runs; the range if they differ).

| suite | strict | lax | padded | padded-3 | copies | copies-3 | keyshares-3 | token | retry |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 3.86x | 7.93x | 7.93x | 3.86x | 3.96x | 3.96x | 2.64x | 7.93x | 0.07x |
| L1-pq | 3.00x | 11.62x | 6.31x | 3.16x | 5.81x | 3.16x | 3.16x | 9.02x | 0.07x |
| L3-pq | 3.00x | 14.16x | 6.23x | 3.00x | 6.23x | 3.00x | 3.00x | 9.02x | 0.07x |
| L5-pq | 3.00x | 17.46x | 6.18x | 3.09x | 6.18x | 3.09x | 3.09x | 8.65x | 0.07x |

Bytes sent → received:

| suite | strict | lax | padded | padded-3 | copies | copies-3 | keyshares-3 | token | retry |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | 1200 → 4631 | 1200 → 9511 | 1200 → 9511 | 1200 → 4631 | 2400 → 9511 | 2400 → 9511 | 3600 → 9511 | 1200 → 9511 | 1200 → 90 |
| L1-pq | 2400 → 7200 | 2400 → 27888 | 3600 → 22726 | 7200 → 22726 | 4800 → 27888 | 7200 → 22726 | 7200 → 22726 | 2400 → 21646 | 2400 → 180 |
| L3-pq | 2400 → 7200 | 2400 → 33978 | 4800 → 29926 | 8400 → 25200 | 4800 → 29926 | 8400 → 25200 | 8400 → 25200 | 2400 → 21646 | 2400 → 180 |
| L5-pq | 2400 → 7200 | 2400 → 41909 | 6000 → 37059 | 12000 → 37059 | 6000 → 37059 | 12000 → 37059 | 12000 → 37059 | 2400 → 20750 | 2400 → 180 |

## kernel-check

The same cells as `webpki` (1 KB), on kernel 7.3.6 against the earlier runs on 7.2.15: medians (ms) and the difference, new − old, with a 95% bootstrap interval.

| network | suite | knobs | handshake 7.2 | handshake 7.3 | diff | TTFB 7.2 | TTFB 7.3 | diff |
|---|---|---|---|---|---|---|---|---|
| broadband | L1-classical | strict | 31.6 | 31.6 | -0.0 [-0.0, -0.0] | 62.6 | 62.6 | -0.0 [-0.0, +0.0] |
| broadband | L1-classical | padded | 31.6 | 31.6 | -0.0 [-0.0, -0.0] | 62.6 | 62.6 | -0.0 [-0.0, -0.0] |
| broadband | L1-pq | strict | 64.4 | 64.4 | -0.0 [-0.0, +0.0] | 94.9 | 94.9 | +0.0 [-0.0, +0.1] |
| broadband | L1-pq | padded | 34.0 | 34.0 | +0.0 [-0.0, +0.1] | 64.5 | 64.5 | -0.0 [-0.0, +0.0] |
| broadband | L5-pq | strict | 95.4 | 95.4 | -0.0 [-0.1, +0.1] | 125.9 | 125.9 | -0.0 [-0.1, +0.1] |
| broadband | L5-pq | padded | 36.2 | 36.3 | +0.1 [+0.0, +0.1] | 66.7 | 66.8 | +0.1 [+0.1, +0.2] |
| lte | L1-classical | strict | 73.2 | 73.1 | -0.0 [-0.0, -0.0] | 144.9 | 144.9 | +0.0 [+0.0, +0.0] |
| lte | L1-classical | padded | 73.2 | 73.1 | -0.0 [-0.0, -0.0] | 144.9 | 144.9 | +0.0 [+0.0, +0.0] |
| lte | L1-pq | strict | 152.9 | 152.9 | +0.0 [-0.0, +0.1] | 224.6 | 224.7 | +0.1 [+0.0, +0.1] |
| lte | L1-pq | padded | 86.0 | 86.0 | -0.0 [-0.1, +0.0] | 157.7 | 157.7 | +0.0 [-0.0, +0.1] |
| lte | L5-pq | strict | 223.5 | 223.5 | +0.0 [-0.0, +0.1] | 295.2 | 295.3 | +0.1 [+0.0, +0.2] |
| lte | L5-pq | padded | 97.2 | 97.2 | -0.0 [-0.0, +0.1] | 168.9 | 168.9 | +0.0 [+0.0, +0.1] |
| slow4g | L1-classical | strict | 175.0 | 175.0 | -0.0 [-0.0, -0.0] | 346.5 | 346.8 | +0.2 [+0.2, +0.2] |
| slow4g | L1-classical | padded | 175.0 | 175.0 | -0.1 [-0.1, -0.0] | 346.6 | 346.8 | +0.2 [+0.2, +0.2] |
| slow4g | L1-pq | strict | 407.4 | 407.4 | -0.1 [-0.1, -0.0] | 570.6 | 570.8 | +0.2 [+0.2, +0.3] |
| slow4g | L1-pq | padded | 274.1 | 274.0 | -0.1 [-0.1, -0.0] | 437.3 | 437.5 | +0.2 [+0.2, +0.3] |
| slow4g | L5-pq | strict | 555.0 | 555.1 | +0.1 [-0.0, +0.1] | 718.2 | 718.5 | +0.3 [+0.3, +0.4] |
| slow4g | L5-pq | padded | 352.2 | 352.1 | -0.0 [-0.1, +0.0] | 515.3 | 515.6 | +0.3 [+0.2, +0.3] |

## first-flight

Median TTFB (ms) of a 1 KB response; the client's first flight in datagrams (dg).

| network | suite | strict | lax | padded | padded-3 | copies-3 | keyshares-3 |
|---|---|---|---|---|---|---|---|
| broadband | L1-classical | 63 (1 dg) | 63 (1 dg) | 63 (1 dg) | 63 (1 dg) | 63 (2 dg) | 64 (3 dg) |
| broadband | L1-pq-kex | 63 (2 dg) | 63 (2 dg) | 63 (2 dg) | 63 (2 dg) | 63 (4 dg) | 64 (3 dg) |
| broadband | L1-pq | 95 (2 dg) | 65 (2 dg) | 65 (3 dg) | 65 (6 dg) | 65 (6 dg) | 65 (6 dg) |
| broadband | L3-pq | 125 (2 dg) | 65 (2 dg) | 65 (4 dg) | 65 (7 dg) | 65 (7 dg) | 66 (7 dg) |
| broadband | L5-pq | 126 (2 dg) | 67 (2 dg) | 67 (5 dg) | 67 (10 dg) | 67 (10 dg) | 67 (10 dg) |
| lte | L1-classical | 145 (1 dg) | 145 (1 dg) | 145 (1 dg) | 145 (1 dg) | 145 (2 dg) | 147 (3 dg) |
| lte | L1-pq-kex | 147 (2 dg) | 147 (2 dg) | 147 (2 dg) | 147 (2 dg) | 147 (4 dg) | 148 (3 dg) |
| lte | L1-pq | 225 (2 dg) | 158 (2 dg) | 158 (3 dg) | 158 (6 dg) | 158 (6 dg) | 159 (6 dg) |
| lte | L3-pq | 288 (2 dg) | 162 (2 dg) | 162 (4 dg) | 162 (7 dg) | 162 (7 dg) | 163 (7 dg) |
| lte | L5-pq | 295 (2 dg) | 169 (2 dg) | 169 (5 dg) | 169 (10 dg) | 169 (10 dg) | 170 (10 dg) |
| slow4g | L1-classical | 347 (1 dg) | 347 (1 dg) | 347 (1 dg) | 347 (1 dg) | 347 (2 dg) | 373 (3 dg) |
| slow4g | L1-pq-kex | 373 (2 dg) | 373 (2 dg) | 373 (2 dg) | 373 (2 dg) | 373 (4 dg) | 387 (3 dg) |
| slow4g | L1-pq | 571 (2 dg) | 437 (2 dg) | 437 (3 dg) | 438 (6 dg) | 438 (6 dg) | 451 (6 dg) |
| slow4g | L3-pq | 671 (2 dg) | 469 (2 dg) | 469 (4 dg) | 469 (7 dg) | 470 (7 dg) | 483 (7 dg) |
| slow4g | L5-pq | 718 (2 dg) | 516 (2 dg) | 516 (5 dg) | 516 (10 dg) | 516 (10 dg) | 529 (10 dg) |
| longhaul | L1-classical | 402 (1 dg) | 402 (1 dg) | 402 (1 dg) | 402 (1 dg) | 402 (2 dg) | 402 (3 dg) |
| longhaul | L1-pq-kex | 402 (2 dg) | 402 (2 dg) | 402 (2 dg) | 402 (2 dg) | 402 (4 dg) | 402 (3 dg) |
| longhaul | L1-pq | 604 (2 dg) | 404 (2 dg) | 404 (3 dg) | 404 (6 dg) | 404 (6 dg) | 404 (6 dg) |
| longhaul | L3-pq | 804 (2 dg) | 405 (2 dg) | 405 (4 dg) | 405 (7 dg) | 405 (7 dg) | 405 (7 dg) |
| longhaul | L5-pq | 805 (2 dg) | 406 (2 dg) | 406 (5 dg) | 406 (10 dg) | 406 (10 dg) | 406 (10 dg) |

## first-flight-loss

Padding against copies under loss, 35 KB: TTFB median / 90th / 99th percentile (ms), failed runs counted as the slowest.

| network | loss_model | suite | padded | padded-3 | copies | copies-3 | keyshares-3 |
|---|---|---|---|---|---|---|---|
| broadband | bern5 | L1-classical | 63 / 329 / 1278 | 63 / 1063 / 3063 | 63 / 175 / 1277 | 63 / 329 / 1357 | 64 / 219 / 1125 |
| broadband | bern5 | L1-pq | 95 / 248 / 1095 | 95 / 278 / 1126 | 95 / 218 / 490 | 95 / 219 / 688 | 95 / 252 / 1045 |
| broadband | bern5 | L5-pq | 98 / 286 / 3542 | 98 / 258 / 1157 | 97 / 281 / 15599 (1 failed) | 97 / 250 / 6226 | 98 / 252 / 423 |
| broadband | bern10 | L1-classical | 63 / 1123 / 3312 (1 failed) | 93 / 1124 / 3063 | 63 / 1123 / 3357 | 63 / 1122 / 3185 | 99 / 377 / 1280 |
| broadband | bern10 | L1-pq | 157 / 519 / 3125 | 157 / 402 / 1711 (1 failed) | 124 / 370 / 1152 | 129 / 359 / 1276 | 130 / 346 / 604 |
| broadband | bern10 | L5-pq | 157 / 550 / 18633 | 156 / 405 / 14764 | 131 / 369 / 15577 | 129 / 361 / 7915 | 157 / 386 / 14978 |
| broadband | ge3 | L1-classical | 63 / 97 / 7062 | 63 / 63 / 1123 | 63 / 63 / 7062 | 63 / 93 / 7126 (1 failed) | 64 / 142 / 1094 (1 failed) |
| broadband | ge3 | L1-pq | 65 / 194 / 3124 | 65 / 125 / 1125 | 65 / 96 / 1126 | 65 / 155 / 1122 | 65 / 250 / 1156 |
| broadband | ge3 | L5-pq | 67 / 303 / 27958 (1 failed) | 67 / 304 / 18389 | 67 / 131 / 7096 | 67 / 128 / 6465 | 68 / 131 / 15132 |
| lte | bern5 | L1-classical | 145 / 698 / 3145 | 145 / 780 / 3145 | 145 / 698 / 1506 | 145 / 698 / 1586 | 147 / 577 / 1056 |
| lte | bern5 | L1-pq | 225 / 640 / 1881 | 228 / 640 / 2350 | 225 / 560 / 941 | 224 / 516 / 855 | 226 / 582 / 947 |
| lte | bern5 | L5-pq | 237 / 648 / 4176 | 237 / 656 / 12001 | 235 / 438 / 1376 | 237 / 723 / 4110 | 237 / 602 / 6139 (1 failed) |
| lte | bern10 | L1-classical | 145 / 2215 / 8704 | 145 / 1509 / 5099 | 145 / 1502 / 2626 | 145 / 1288 / 2144 | 220 / 847 / 2392 |
| lte | bern10 | L1-pq | 368 / 1112 / 3298 | 362 / 856 / 2451 | 300 / 818 / 2613 | 311 / 818 / 3232 | 293 / 792 / 2103 |
| lte | bern10 | L5-pq | 350 / 1090 / 16932 (1 failed) | 379 / 1442 / 14581 | 309 / 743 / >60 s (2 failed) | 319 / 1008 / 12880 | 329 / 838 / 12750 |
| lte | ge3 | L1-classical | 145 / 324 / 4274 | 145 / 226 / 7145 (1 failed) | 145 / 216 / 1368 | 145 / 145 / 2630 | 147 / 227 / 2019 |
| lte | ge3 | L1-pq | 158 / 442 / 1932 | 158 / 473 / 1543 | 158 / 388 / 839 | 158 / 516 / 2286 | 159 / 447 / 1380 |
| lte | ge3 | L5-pq | 169 / 437 / 3545 | 170 / 578 / 2013 | 170 / 580 / 3435 | 170 / 369 / 1468 | 170 / 362 / 1692 |

Handshakes with a client probe timeout / TTFB over 1 s or failed / mean TTFB of completed runs (ms):

| network | loss_model | suite | padded | padded-3 | copies | copies-3 | keyshares-3 |
|---|---|---|---|---|---|---|---|
| broadband | bern5 | L1-classical | 8% / 7.5% / 172 | 12% / 11.5% / 228 | 3% / 4.0% / 132 | 6% / 5.0% / 145 | 22% / 2.0% / 123 |
| broadband | bern5 | L1-pq | 16% / 1.0% / 131 | 24% / 2.5% / 155 | 8% / 0.0% / 111 | 9% / 0.0% / 123 | 12% / 1.0% / 134 |
| broadband | bern5 | L5-pq | 20% / 2.0% / 245 | 22% / 1.0% / 187 | 10% / 3.0% / 308 | 10% / 1.5% / 188 | 8% / 0.5% / 130 |
| broadband | bern10 | L1-classical | 19% / 19.0% / 389 | 22% / 22.0% / 391 | 16% / 14.0% / 299 | 12% / 10.0% / 256 | 37% / 2.5% / 194 |
| broadband | bern10 | L1-pq | 40% / 7.5% / 287 | 34% / 4.0% / 225 | 22% / 1.5% / 194 | 23% / 2.5% / 203 | 28% / 0.5% / 184 |
| broadband | bern10 | L5-pq | 35% / 9.0% / 712 | 32% / 4.0% / 573 | 18% / 2.0% / 425 | 18% / 4.0% / 349 | 22% / 3.0% / 473 |
| broadband | ge3 | L1-classical | 6% / 5.5% / 224 | 5% / 2.5% / 108 | 3% / 3.5% / 188 | 3% / 4.0% / 141 | 8% / 1.5% / 93 |
| broadband | ge3 | L1-pq | 12% / 3.5% / 168 | 3% / 1.5% / 106 | 5% / 1.5% / 101 | 4% / 1.0% / 101 | 9% / 2.0% / 132 |
| broadband | ge3 | L5-pq | 10% / 5.5% / 381 | 12% / 6.0% / 454 | 6% / 1.5% / 256 | 4% / 2.5% / 233 | 6% / 2.5% / 358 |
| lte | bern5 | L1-classical | 10% / 9.0% / 312 | 10% / 9.5% / 340 | 6% / 6.0% / 262 | 7% / 6.5% / 295 | 23% / 2.0% / 260 |
| lte | bern5 | L1-pq | 17% / 3.5% / 326 | 20% / 3.0% / 341 | 12% / 0.5% / 275 | 5% / 0.0% / 269 | 12% / 0.5% / 280 |
| lte | bern5 | L5-pq | 19% / 2.0% / 399 | 18% / 3.5% / 515 | 7% / 1.5% / 305 | 12% / 3.5% / 442 | 8% / 2.5% / 369 |
| lte | bern10 | L1-classical | 24% / 24.5% / 749 | 24% / 24.0% / 686 | 19% / 17.5% / 480 | 11% / 10.5% / 364 | 38% / 8.0% / 382 |
| lte | bern10 | L1-pq | 38% / 11.0% / 550 | 36% / 7.0% / 477 | 24% / 7.5% / 446 | 22% / 4.5% / 462 | 32% / 6.5% / 420 |
| lte | bern10 | L5-pq | 30% / 11.0% / 729 | 32% / 14.5% / 1001 | 16% / 6.5% / 691 | 23% / 10.0% / 663 | 22% / 7.0% / 684 |
| lte | ge3 | L1-classical | 4% / 5.5% / 280 | 4% / 3.5% / 250 | 4% / 4.0% / 211 | 2% / 2.5% / 204 | 5% / 2.0% / 213 |
| lte | ge3 | L1-pq | 6% / 3.0% / 252 | 8% / 3.0% / 257 | 6% / 0.5% / 215 | 7% / 2.0% / 277 | 8% / 1.5% / 241 |
| lte | ge3 | L5-pq | 10% / 3.0% / 291 | 6% / 5.0% / 297 | 8% / 5.0% / 360 | 2% / 1.0% / 249 | 5% / 1.5% / 254 |

## certs

The server's flight (UDP bytes the client received until the handshake completed) and the median handshake.

| network | suite | strict | strict-brotli | strict-brotli-suppress | strict-suppress |
|---|---|---|---|---|---|
| lte | L1-classical | 2.1 KB, 73 ms | 1.6 KB, 73 ms | 1.2 KB, 73 ms | 1.4 KB, 73 ms |
| lte | L1-pq | 19.8 KB, 153 ms | 19.1 KB, 152 ms | 15.0 KB, 150 ms | 15.1 KB, 150 ms |
| lte | L3-pq | 26.1 KB, 217 ms | 25.3 KB, 157 ms | 19.4 KB, 153 ms | 19.7 KB, 153 ms |
| lte | L5-pq | 35.2 KB, 223 ms | 34.5 KB, 223 ms | 26.4 KB, 217 ms | 26.6 KB, 218 ms |
| lte | L1-pq-mixed | 24.0 KB, 156 ms | 23.2 KB, 156 ms | 15.9 KB, 150 ms | 16.1 KB, 151 ms |
| lte | L1-pq-mtc | 7.9 KB, 77 ms | 7.9 KB, 77 ms | 7.9 KB, 77 ms | 7.9 KB, 77 ms |
| lte | L5-pq-mtc | 12.1 KB, 148 ms | 12.1 KB, 148 ms | 12.1 KB, 148 ms | 12.1 KB, 148 ms |
| longhaul | L1-classical | 2.1 KB, 201 ms | 1.6 KB, 201 ms | 1.2 KB, 201 ms | 1.4 KB, 201 ms |
| longhaul | L1-pq | 18.6 KB, 403 ms | 17.9 KB, 403 ms | 13.8 KB, 403 ms | 13.9 KB, 403 ms |
| longhaul | L3-pq | 24.8 KB, 603 ms | 24.0 KB, 603 ms | 18.2 KB, 404 ms | 18.5 KB, 403 ms |
| longhaul | L5-pq | 33.8 KB, 605 ms | 33.1 KB, 604 ms | 25.1 KB, 604 ms | 25.3 KB, 604 ms |
| longhaul | L1-pq-mixed | 22.7 KB, 603 ms | 21.9 KB, 603 ms | 14.7 KB, 403 ms | 14.9 KB, 403 ms |
| longhaul | L1-pq-mtc | 6.7 KB, 202 ms | 6.7 KB, 202 ms | 6.7 KB, 202 ms | 6.7 KB, 202 ms |
| longhaul | L5-pq-mtc | 10.9 KB, 403 ms | 10.9 KB, 403 ms | 10.9 KB, 403 ms | 10.9 KB, 403 ms |

## hint

The client's first flight (datagrams: the table's padding, `padded-3`, against the server's announced flight, `hinted-3`) and the median handshake.

| network | suite | strict | padded-3 | padded-3-brotli | padded-3-suppress | hinted-3 | hinted-3-brotli | hinted-3-suppress |
|---|---|---|---|---|---|---|---|---|
| lte | L1-classical | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) | 1 dg, 73 ms (1.0 RTT) |
| lte | L1-pq | 2 dg, 153 ms (2.2 RTT) | 6 dg, 86 ms (1.2 RTT) | 6 dg, 85 ms (1.2 RTT) | 6 dg, 83 ms (1.2 RTT) | 6 dg, 86 ms (1.2 RTT) | 6 dg, 85 ms (1.2 RTT) | 5 dg, 83 ms (1.2 RTT) |
| lte | L3-pq | 2 dg, 217 ms (3.1 RTT) | 7 dg, 91 ms (1.3 RTT) | 7 dg, 90 ms (1.3 RTT) | 7 dg, 86 ms (1.2 RTT) | 8 dg, 91 ms (1.3 RTT) | 7 dg, 90 ms (1.3 RTT) | 6 dg, 86 ms (1.2 RTT) |
| lte | L5-pq | 2 dg, 224 ms (3.2 RTT) | 10 dg, 97 ms (1.4 RTT) | 10 dg, 97 ms (1.4 RTT) | 10 dg, 91 ms (1.3 RTT) | 10 dg, 97 ms (1.4 RTT) | 10 dg, 97 ms (1.4 RTT) | 8 dg, 91 ms (1.3 RTT) |
| lte | L1-pq-mixed | 2 dg, 156 ms (2.2 RTT) | 6 dg, 146 ms (2.1 RTT) | 6 dg, 146 ms (2.1 RTT) | 6 dg, 84 ms (1.2 RTT) | 7 dg, 89 ms (1.3 RTT) | 7 dg, 89 ms (1.3 RTT) | 5 dg, 84 ms (1.2 RTT) |
| lte | L1-pq-mtc | 2 dg, 77 ms (1.1 RTT) | 6 dg, 77 ms (1.1 RTT) | 6 dg, 77 ms (1.1 RTT) | 6 dg, 77 ms (1.1 RTT) | 3 dg, 77 ms (1.1 RTT) | 3 dg, 77 ms (1.1 RTT) | 3 dg, 77 ms (1.1 RTT) |
| lte | L5-pq-mtc | 2 dg, 148 ms (2.1 RTT) | 10 dg, 81 ms (1.2 RTT) | 10 dg, 81 ms (1.2 RTT) | 10 dg, 81 ms (1.2 RTT) | 4 dg, 81 ms (1.2 RTT) | 4 dg, 81 ms (1.2 RTT) | 4 dg, 81 ms (1.2 RTT) |
| longhaul | L1-classical | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) | 1 dg, 201 ms (1.0 RTT) |
| longhaul | L1-pq | 2 dg, 403 ms (2.0 RTT) | 6 dg, 203 ms (1.0 RTT) | 6 dg, 203 ms (1.0 RTT) | 6 dg, 203 ms (1.0 RTT) | 6 dg, 203 ms (1.0 RTT) | 5 dg, 203 ms (1.0 RTT) | 4 dg, 203 ms (1.0 RTT) |
| longhaul | L3-pq | 2 dg, 603 ms (3.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 6 dg, 204 ms (1.0 RTT) |
| longhaul | L5-pq | 2 dg, 604 ms (3.0 RTT) | 10 dg, 205 ms (1.0 RTT) | 10 dg, 206 ms (1.0 RTT) | 10 dg, 205 ms (1.0 RTT) | 10 dg, 206 ms (1.0 RTT) | 10 dg, 206 ms (1.0 RTT) | 7 dg, 205 ms (1.0 RTT) |
| longhaul | L1-pq-mixed | 2 dg, 603 ms (3.0 RTT) | 6 dg, 403 ms (2.0 RTT) | 6 dg, 403 ms (2.0 RTT) | 6 dg, 203 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 7 dg, 204 ms (1.0 RTT) | 5 dg, 203 ms (1.0 RTT) |
| longhaul | L1-pq-mtc | 2 dg, 202 ms (1.0 RTT) | 6 dg, 202 ms (1.0 RTT) | 6 dg, 202 ms (1.0 RTT) | 6 dg, 202 ms (1.0 RTT) | 2 dg, 202 ms (1.0 RTT) | 2 dg, 202 ms (1.0 RTT) | 2 dg, 202 ms (1.0 RTT) |
| longhaul | L5-pq-mtc | 2 dg, 403 ms (2.0 RTT) | 10 dg, 203 ms (1.0 RTT) | 10 dg, 203 ms (1.0 RTT) | 10 dg, 203 ms (1.0 RTT) | 4 dg, 203 ms (1.0 RTT) | 4 dg, 203 ms (1.0 RTT) | 4 dg, 203 ms (1.0 RTT) |

## bottleneck

Median TTFB / TTLB of 35 KB, and the packets the server declared lost before the response (its handshake flight: it reports its counts in the response header), mean per connection; per queue and competing flows. The drop-tail cells with a competing flow are `bottleneck-competing`'s, which ran them again with the flow sending one segment per buffer (see that section).

| network | bottleneck | competing | suite | strict | lax | padded-3 | copies-3 |
|---|---|---|---|---|---|---|---|
| lte | bdp1 | 0 | L1-classical | 145 / 231 ms, lost 0.0 | 145 / 169 ms, lost 0.0 | 145 / 169 ms, lost 0.0 | 145 / 169 ms, lost 0.0 |
| lte | bdp1 | 0 | L1-pq | 225 / 309 ms, lost 0.0 | 158 / 182 ms, lost 0.0 | 158 / 182 ms, lost 0.0 | 158 / 182 ms, lost 0.0 |
| lte | bdp1 | 0 | L5-pq | 295 / 375 ms, lost 0.0 | 169 / 193 ms, lost 0.0 | 169 / 193 ms, lost 0.0 | 169 / 193 ms, lost 0.0 |
| lte | bdp1 | 1 | L1-classical | 215 / 343 ms, lost 0.0 | 215 / 240 ms, lost 0.0 | 219 / 243 ms, lost 0.0 | 215 / 240 ms, lost 0.0 |
| lte | bdp1 | 1 | L1-pq | 336 / 469 ms, lost 0.0 | 229 / 254 ms, lost 0.0 | 226 / 251 ms, lost 0.0 | 228 / 252 ms, lost 0.0 |
| lte | bdp1 | 1 | L5-pq | 461 / 597 ms, lost 0.0 | 244 / 268 ms, lost 0.4 | 238 / 262 ms, lost 0.0 | 240 / 264 ms, lost 0.0 |
| lte | bdp05 | 0 | L1-classical | 145 / 231 ms, lost 0.0 | 145 / 169 ms, lost 0.0 | 145 / 169 ms, lost 0.0 | 145 / 169 ms, lost 0.0 |
| lte | bdp05 | 0 | L1-pq | 225 / 309 ms, lost 0.0 | 158 / 182 ms, lost 0.0 | 158 / 182 ms, lost 0.0 | 158 / 182 ms, lost 0.0 |
| lte | bdp05 | 0 | L5-pq | 295 / 375 ms, lost 0.0 | 169 / 193 ms, lost 0.0 | 169 / 193 ms, lost 0.0 | 169 / 193 ms, lost 0.0 |
| lte | bdp05 | 1 | L1-classical | 150 / 244 ms, lost 0.0 | 150 / 174 ms, lost 0.0 | 149 / 174 ms, lost 0.0 | 147 / 172 ms, lost 0.0 |
| lte | bdp05 | 1 | L1-pq | 232 / 330 ms, lost 0.0 | 166 / 191 ms, lost 0.0 | 161 / 185 ms, lost 0.0 | 160 / 185 ms, lost 0.0 |
| lte | bdp05 | 1 | L5-pq | 320 / 419 ms, lost 0.1 | 174 / 198 ms, lost 0.1 | 173 / 197 ms, lost 0.0 | 173 / 197 ms, lost 0.0 |
| lte | fq_codel | 0 | L1-classical | 141 / 226 ms, lost 0.0 | 142 / 165 ms, lost 0.0 | 142 / 165 ms, lost 0.0 | 142 / 165 ms, lost 0.0 |
| lte | fq_codel | 0 | L1-pq | 219 / 302 ms, lost 0.0 | 153 / 177 ms, lost 0.0 | 153 / 177 ms, lost 0.0 | 153 / 177 ms, lost 0.0 |
| lte | fq_codel | 0 | L5-pq | 289 / 366 ms, lost 0.0 | 164 / 188 ms, lost 0.0 | 164 / 188 ms, lost 0.0 | 164 / 188 ms, lost 0.0 |
| lte | fq_codel | 1 | L1-classical | 144 / 243 ms, lost 0.0 | 143 / 190 ms, lost 0.0 | 144 / 190 ms, lost 0.0 | 144 / 190 ms, lost 0.0 |
| lte | fq_codel | 1 | L1-pq | 227 / 324 ms, lost 0.0 | 166 / 212 ms, lost 0.0 | 166 / 212 ms, lost 0.0 | 166 / 212 ms, lost 0.0 |
| lte | fq_codel | 1 | L5-pq | 295 / 381 ms, lost 0.0 | 187 / 234 ms, lost 0.0 | 187 / 234 ms, lost 0.0 | 187 / 234 ms, lost 0.0 |
| lte | cake | 0 | L1-classical | 143 / 285 ms, lost 0.0 | 143 / 220 ms, lost 0.0 | 143 / 220 ms, lost 0.0 | 143 / 220 ms, lost 0.0 |
| lte | cake | 0 | L1-pq | 221 / 306 ms, lost 0.0 | 222 / 297 ms, lost 0.7 | 222 / 297 ms, lost 0.6 | 222 / 297 ms, lost 0.6 |
| lte | cake | 0 | L5-pq | 295 / 437 ms, lost 0.7 | 223 / 298 ms, lost 0.7 | 223 / 298 ms, lost 0.6 | 222 / 298 ms, lost 0.5 |
| lte | cake | 1 | L1-classical | 143 / 292 ms, lost 0.0 | 143 / 224 ms, lost 0.0 | 143 / 223 ms, lost 0.0 | 143 / 224 ms, lost 0.0 |
| lte | cake | 1 | L1-pq | 285 / 501 ms, lost 0.8 | 224 / 304 ms, lost 0.6 | 223 / 304 ms, lost 0.5 | 224 / 304 ms, lost 0.6 |
| lte | cake | 1 | L5-pq | 299 / 442 ms, lost 0.6 | 225 / 306 ms, lost 0.7 | 225 / 306 ms, lost 0.6 | 225 / 306 ms, lost 0.7 |
| slow4g | bdp1 | 0 | L1-classical | 348 / 618 ms, lost 0.0 | 348 / 1013 ms, lost 0.0 | 348 / 1013 ms, lost 0.0 | 348 / 1013 ms, lost 0.0 |
| slow4g | bdp1 | 0 | L1-pq | 572 / 830 ms, lost 0.0 | 439 / 1093 ms, lost 0.0 | 439 / 1098 ms, lost 0.0 | 439 / 1098 ms, lost 0.0 |
| slow4g | bdp1 | 0 | L5-pq | 720 / 941 ms, lost 0.0 | 961 / 1155 ms, lost 4.0 | 517 / 1171 ms, lost 0.0 | 517 / 1171 ms, lost 0.0 |
| slow4g | bdp1 | 1 | L1-classical | 348 / 675 ms, lost 0.0 | 348 / 1017 ms, lost 0.0 | 348 / 1014 ms, lost 0.0 | 348 / 1013 ms, lost 0.0 |
| slow4g | bdp1 | 1 | L1-pq | 587 / 905 ms, lost 0.0 | 454 / 1104 ms, lost 0.0 | 439 / 1104 ms, lost 0.0 | 439 / 1099 ms, lost 0.0 |
| slow4g | bdp1 | 1 | L5-pq | 811 / 1140 ms, lost 0.6 | 986 / 1297 ms, lost 6.6 | 517 / 1172 ms, lost 0.0 | 517 / 1172 ms, lost 0.0 |
| slow4g | bdp05 | 0 | L1-classical | 348 / 659 ms, lost 0.0 | 348 / 1350 ms, lost 0.0 | 348 / 1350 ms, lost 0.0 | 348 / 1350 ms, lost 0.0 |
| slow4g | bdp05 | 0 | L1-pq | 572 / 886 ms, lost 0.0 | 829 / 1206 ms, lost 4.0 | 439 / 1424 ms, lost 0.0 | 439 / 1424 ms, lost 0.0 |
| slow4g | bdp05 | 0 | L5-pq | 842 / 1207 ms, lost 4.0 | 1278 / 1633 ms, lost 20.0 | 575 / 1564 ms, lost 0.0 | 575 / 1565 ms, lost 0.0 |
| slow4g | bdp05 | 1 | L1-classical | 348 / 874 ms, lost 0.0 | 348 / 1367 ms, lost 0.0 | 348 / 1361 ms, lost 0.0 | 348 / 1361 ms, lost 0.0 |
| slow4g | bdp05 | 1 | L1-pq | 572 / 1033 ms, lost 0.0 | 839 / 1389 ms, lost 4.8 | 439 / 1429 ms, lost 0.0 | 439 / 1436 ms, lost 0.0 |
| slow4g | bdp05 | 1 | L5-pq | 1037 / 1510 ms, lost 5.1 | 1297 / 1683 ms, lost 24.1 | 575 / 1574 ms, lost 0.0 | 576 / 1576 ms, lost 0.1 |
| slow4g | fq_codel | 0 | L1-classical | 301 / 558 ms, lost 0.0 | 302 / 579 ms, lost 0.0 | 302 / 579 ms, lost 0.0 | 302 / 579 ms, lost 0.0 |
| slow4g | fq_codel | 0 | L1-pq | 502 / 752 ms, lost 0.0 | 387 / 665 ms, lost 0.0 | 387 / 665 ms, lost 0.0 | 387 / 665 ms, lost 0.0 |
| slow4g | fq_codel | 0 | L5-pq | 642 / 850 ms, lost 0.0 | 582 / 860 ms, lost 1.0 | 582 / 860 ms, lost 1.0 | 582 / 860 ms, lost 1.0 |
| slow4g | fq_codel | 1 | L1-classical | 304 / 749 ms, lost 0.0 | 305 / 755 ms, lost 0.0 | 304 / 752 ms, lost 0.0 | 304 / 753 ms, lost 0.0 |
| slow4g | fq_codel | 1 | L1-pq | 543 / 985 ms, lost 0.0 | 593 / 1043 ms, lost 0.9 | 590 / 1042 ms, lost 0.9 | 594 / 1041 ms, lost 0.9 |
| slow4g | fq_codel | 1 | L5-pq | 742 / 1160 ms, lost 1.0 | 709 / 1150 ms, lost 2.2 | 710 / 1145 ms, lost 2.2 | 704 / 1143 ms, lost 2.1 |
| slow4g | cake | 0 | L1-classical | 319 / 634 ms, lost 0.0 | 319 / 594 ms, lost 0.0 | 319 / 594 ms, lost 0.0 | 319 / 594 ms, lost 0.0 |
| slow4g | cake | 0 | L1-pq | 528 / 789 ms, lost 0.0 | 520 / 713 ms, lost 0.6 | 413 / 723 ms, lost 0.0 | 413 / 723 ms, lost 0.0 |
| slow4g | cake | 0 | L5-pq | 667 / 888 ms, lost 0.0 | 596 / 788 ms, lost 1.7 | 488 / 798 ms, lost 0.1 | 488 / 798 ms, lost 0.1 |
| slow4g | cake | 1 | L1-classical | 326 / 798 ms, lost 0.0 | 326 / 782 ms, lost 0.0 | 326 / 786 ms, lost 0.0 | 324 / 780 ms, lost 0.0 |
| slow4g | cake | 1 | L1-pq | 632 / 1091 ms, lost 0.5 | 632 / 1135 ms, lost 1.7 | 632 / 1145 ms, lost 1.7 | 632 / 1134 ms, lost 1.6 |
| slow4g | cake | 1 | L5-pq | 801 / 1208 ms, lost 0.9 | 757 / 1243 ms, lost 3.9 | 767 / 1242 ms, lost 3.8 | 752 / 1245 ms, lost 4.0 |

## bottleneck-competing

The drop-tail cells with a competing flow, run again with the download sending one TCP segment per buffer (`gso_max_segs 1`), against bottleneck's first runs, whose buffers held two. Median TTFB / TTLB of 35 KB (ms), first runs → rerun, and the server's packets declared lost in the handshake, mean per connection, where at least 0.05.

| network | bottleneck | suite | strict | lax | padded-3 | copies-3 |
|---|---|---|---|---|---|---|
| lte | bdp1 | L1-classical | 292 / 461 → 215 / 343 | 293 / 317 → 215 / 240 | 297 / 321 → 219 / 243 | 290 / 314 → 215 / 240 |
| lte | bdp1 | L1-pq | 452 / 622 → 336 / 469 | 308 / 332 → 229 / 254 | 304 / 328 → 226 / 251 | 309 / 333 → 228 / 252 |
| lte | bdp1 | L5-pq | 611 / 782 → 461 / 597 | 320 / 344 (lost 0.1) → 244 / 268 (lost 0.4) | 318 / 342 → 238 / 262 | 320 / 345 → 240 / 264 |
| lte | bdp05 | L1-classical | 168 / 275 → 150 / 244 | 166 / 190 → 150 / 174 | 168 / 192 → 149 / 174 | 158 / 182 → 147 / 172 |
| lte | bdp05 | L1-pq | 255 / 360 → 232 / 330 | 181 / 205 → 166 / 191 | 174 / 198 → 161 / 185 | 180 / 204 → 160 / 185 |
| lte | bdp05 | L5-pq | 340 / 444 → 320 / 419 (lost 0.1) | 194 / 218 → 174 / 198 (lost 0.1) | 186 / 210 → 173 / 197 | 195 / 219 → 173 / 197 |
| slow4g | bdp1 | L1-classical | 361 / 720 → 348 / 675 | 354 / 1049 → 348 / 1017 | 355 / 1040 → 348 / 1014 | 359 / 1049 → 348 / 1013 |
| slow4g | bdp1 | L1-pq | 635 / 991 → 587 / 905 | 467 / 1125 → 454 / 1104 | 459 / 1139 → 439 / 1104 | 452 / 1139 → 439 / 1099 |
| slow4g | bdp1 | L5-pq | 901 / 1406 (lost 0.2) → 811 / 1140 (lost 0.6) | 1000 / 1326 (lost 6.7) → 986 / 1297 (lost 6.6) | 538 / 1198 (lost 0.3) → 517 / 1172 | 530 / 1197 → 517 / 1172 |
| slow4g | bdp05 | L1-classical | 348 / 929 → 348 / 874 | 348 / 1394 → 348 / 1367 | 348 / 1397 → 348 / 1361 | 348 / 1397 → 348 / 1361 |
| slow4g | bdp05 | L1-pq | 590 / 1198 (lost 0.5) → 572 / 1033 | 847 / 1460 (lost 4.7) → 839 / 1389 (lost 4.8) | 439 / 1465 → 439 / 1429 | 439 / 1463 (lost 0.1) → 439 / 1436 |
| slow4g | bdp05 | L5-pq | 1099 / 1719 (lost 7.1) → 1037 / 1510 (lost 5.1) | 1324 / 1778 (lost 23.8) → 1297 / 1683 (lost 24.1) | 615 / 1630 (lost 1.1) → 575 / 1574 | 615 / 1622 (lost 0.8) → 576 / 1576 (lost 0.1) |

The downlink queue at the end of each phase (its limit in buffers): first runs, rerun.

| network | bottleneck | limit | first runs | rerun |
|---|---|---|---|---|
| lte | bdp1 | 84 | 50 buffers, 150 KB (2998 B each) | 54 buffers, 82 KB (1514 B each) |
| lte | bdp05 | 42 | 20 buffers, 56 KB (2801 B each) | 26 buffers, 39 KB (1514 B each) |
| slow4g | bdp1 | 24 | 4 buffers, 12 KB (3028 B each) | 4 buffers, 6 KB (1514 B each) |
| slow4g | bdp05 | 12 | 1 buffers, 3 KB (3028 B each) | empty |

## resume

Median TTFB (ms): a full handshake, a resumed one, a resumed one with the request as 0-RTT data; how many runs resumed and had their 0-RTT data accepted; and the medians weighted as if 37% of connections resume (Cloudflare), without and with 0-RTT.

| network | suite | full | resumed | 0-RTT | resumed runs | 0-RTT accepted | weighted | weighted 0-RTT |
|---|---|---|---|---|---|---|---|---|
| broadband | L1-classical | 63 | 62 | 31 | 100/100 | 100/100 | 62 | 51 |
| broadband | L1-pq-kex | 63 | 63 | 32 | 100/100 | 100/100 | 63 | 52 |
| broadband | L1-pq | 95 | 63 | 32 | 100/100 | 100/100 | 83 | 72 |
| broadband | L3-pq | 125 | 63 | 32 | 100/100 | 100/100 | 102 | 90 |
| broadband | L5-pq | 126 | 63 | 32 | 100/100 | 100/100 | 103 | 91 |
| lte | L1-classical | 145 | 145 | 73 | 100/100 | 100/100 | 145 | 118 |
| lte | L1-pq-kex | 147 | 147 | 75 | 100/100 | 100/100 | 147 | 120 |
| lte | L1-pq | 225 | 147 | 75 | 100/100 | 100/100 | 196 | 169 |
| lte | L3-pq | 288 | 147 | 75 | 100/100 | 100/100 | 236 | 209 |
| lte | L5-pq | 295 | 147 | 75 | 100/100 | 100/100 | 240 | 214 |
| slow4g | L1-classical | 347 | 346 | 177 | 100/100 | 100/100 | 347 | 284 |
| slow4g | L1-pq-kex | 373 | 373 | 197 | 100/100 | 100/100 | 373 | 308 |
| slow4g | L1-pq | 571 | 373 | 197 | 100/100 | 100/100 | 498 | 433 |
| slow4g | L3-pq | 671 | 373 | 197 | 100/100 | 100/100 | 560 | 495 |
| slow4g | L5-pq | 719 | 373 | 198 | 100/100 | 100/100 | 591 | 526 |
| longhaul | L1-classical | 402 | 402 | 201 | 100/100 | 100/100 | 402 | 328 |
| longhaul | L1-pq-kex | 402 | 402 | 201 | 100/100 | 100/100 | 402 | 328 |
| longhaul | L1-pq | 604 | 402 | 201 | 100/100 | 100/100 | 529 | 455 |
| longhaul | L3-pq | 804 | 402 | 202 | 100/100 | 100/100 | 655 | 581 |
| longhaul | L5-pq | 805 | 402 | 201 | 100/100 | 100/100 | 656 | 582 |

## burst

3% loss in bursts of 2, 6 and 10 packets, 35 KB: TTFB median / 90th / 99th percentile (ms), failed runs counted as the slowest.

| network | loss_model | suite | strict | padded | copies |
|---|---|---|---|---|---|
| broadband | ge3-b2 | L1-classical | 63 / 295 / 3232 (1 failed) | 63 / 140 / 1123 | 63 / 93 / 1276 |
| broadband | ge3-b2 | L1-pq | 95 / 316 / >60 s (5 failed) | 65 / 188 / 1393 | 65 / 157 / 1126 |
| broadband | ge3-b2 | L5-pq | 126 / 340 / 37442 | 68 / 160 / 1127 | 68 / 189 / 649 |
| broadband | ge3-b6 | L1-classical | 63 / 63 / >60 s (2 failed) | 63 / 63 / >60 s (2 failed) | 63 / 63 / 3255 (1 failed) |
| broadband | ge3-b6 | L1-pq | 95 / 761 / >60 s (5 failed) | 65 / 218 / 3096 | 65 / 146 / 2996 (1 failed) |
| broadband | ge3-b6 | L5-pq | 126 / 252 / 23378 (1 failed) | 67 / 303 / >60 s (2 failed) | 67 / 196 / 1519 (1 failed) |
| broadband | ge3-b10 | L1-classical | 63 / 63 / >60 s (6 failed) | 63 / 783 / >60 s (9 failed) | 63 / 63 / >60 s (7 failed) |
| broadband | ge3-b10 | L1-pq | 95 / 3124 / >60 s (13 failed) | 65 / 96 / >60 s (5 failed) | 65 / 249 / >60 s (4 failed) |
| broadband | ge3-b10 | L5-pq | 126 / 1140 / >60 s (4 failed) | 67 / 280 / >60 s (4 failed) | 67 / 201 / >60 s (3 failed) |
| lte | ge3-b2 | L1-classical | 145 / 225 / 3145 | 145 / 324 / 2631 (1 failed) | 145 / 297 / 2683 |
| lte | ge3-b2 | L1-pq | 225 / 706 / >60 s (6 failed) | 158 / 371 / 1306 | 158 / 438 / 1300 |
| lte | ge3-b2 | L5-pq | 297 / 512 / 43833 (1 failed) | 170 / 439 / 3378 | 170 / 462 / 3599 |
| lte | ge3-b6 | L1-classical | 145 / 145 / >60 s (2 failed) | 145 / 698 / >60 s (2 failed) | 145 / 145 / 3144 |
| lte | ge3-b6 | L1-pq | 225 / 540 / >60 s (4 failed) | 158 / 640 / >60 s (2 failed) | 158 / 507 / >60 s (2 failed) |
| lte | ge3-b6 | L5-pq | 296 / 1366 / >60 s (4 failed) | 169 / 651 / 13232 (1 failed) | 169 / 329 / 3368 |
| lte | ge3-b10 | L1-classical | 145 / 146 / >60 s (8 failed) | 145 / 145 / >60 s (6 failed) | 145 / 325 / >60 s (8 failed) |
| lte | ge3-b10 | L1-pq | 225 / 2353 / >60 s (13 failed) | 158 / 374 / >60 s (8 failed) | 158 / 505 / >60 s (2 failed) |
| lte | ge3-b10 | L5-pq | 296 / 1187 / >60 s (5 failed) | 169 / 652 / >60 s (4 failed) | 169 / 543 / >60 s (2 failed) |

Handshakes with a client probe timeout / TTFB over 1 s or failed / mean TTFB of completed runs (ms):

| network | loss_model | suite | strict | padded | copies |
|---|---|---|---|---|---|
| broadband | ge3-b2 | L1-classical | 8% / 6.0% / 159 | 6% / 6.0% / 144 | 5% / 5.0% / 122 |
| broadband | ge3-b2 | L1-pq | 14% / 6.0% / 174 | 7% / 3.5% / 139 | 7% / 1.5% / 107 |
| broadband | ge3-b2 | L5-pq | 20% / 6.5% / 1038 | 6% / 1.5% / 195 | 4% / 0.5% / 106 |
| broadband | ge3-b6 | L1-classical | 4% / 6.0% / 275 | 6% / 7.0% / 249 | 0% / 2.0% / 103 |
| broadband | ge3-b6 | L1-pq | 10% / 9.5% / 298 | 8% / 5.5% / 178 | 5% / 3.0% / 123 |
| broadband | ge3-b6 | L5-pq | 12% / 5.5% / 359 | 11% / 7.0% / 190 | 8% / 4.5% / 131 |
| broadband | ge3-b10 | L1-classical | 2% / 5.0% / 157 | 5% / 9.5% / 262 | 2% / 6.0% / 101 |
| broadband | ge3-b10 | L1-pq | 6% / 12.5% / 335 | 6% / 6.0% / 193 | 6% / 6.0% / 154 |
| broadband | ge3-b10 | L5-pq | 13% / 10.5% / 532 | 8% / 8.0% / 195 | 6% / 6.5% / 494 |
| lte | ge3-b2 | L1-classical | 6% / 5.5% / 252 | 6% / 6.5% / 229 | 4% / 6.0% / 263 |
| lte | ge3-b2 | L1-pq | 12% / 6.5% / 338 | 8% / 2.0% / 232 | 8% / 2.0% / 244 |
| lte | ge3-b2 | L5-pq | 8% / 4.0% / 710 | 10% / 3.5% / 298 | 2% / 1.0% / 326 |
| lte | ge3-b6 | L1-classical | 2% / 3.5% / 242 | 7% / 9.5% / 381 | 3% / 3.5% / 230 |
| lte | ge3-b6 | L1-pq | 8% / 6.0% / 383 | 6% / 7.0% / 342 | 6% / 4.0% / 276 |
| lte | ge3-b6 | L5-pq | 13% / 10.0% / 541 | 8% / 7.5% / 384 | 7% / 5.0% / 297 |
| lte | ge3-b10 | L1-classical | 4% / 7.0% / 263 | 3% / 6.0% / 223 | 4% / 8.0% / 312 |
| lte | ge3-b10 | L1-pq | 8% / 10.5% / 426 | 4% / 6.0% / 281 | 7% / 7.5% / 407 |
| lte | ge3-b10 | L5-pq | 10% / 10.5% / 643 | 6% / 8.0% / 408 | 8% / 6.5% / 358 |

## cc

Median TTFB / TTLB (ms), CUBIC (quiche's default) against BBRv2.

| size | network | suite | strict | strict-bbr2 | lax | lax-bbr2 | padded | padded-bbr2 |
|---|---|---|---|---|---|---|---|---|
| 1MB | broadband | L1-classical | 63 / 265 | 63 / 348 | 63 / 219 | 63 / 317 | 63 / 219 | 63 / 317 |
| 1MB | broadband | L1-pq | 95 / 294 | 111 / 368 | 65 / 221 | 92 / 351 | 65 / 221 | 92 / 351 |
| 1MB | broadband | L5-pq | 126 / 304 | 135 / 357 | 67 / 223 | 109 / 326 | 67 / 223 | 110 / 327 |
| 1MB | lte | L1-classical | 145 / 1011 | 145 / 1091 | 145 / 928 | 145 / 970 | 145 / 928 | 145 / 970 |
| 1MB | lte | L1-pq | 225 / 1098 | 260 / 1149 | 158 / 941 | 176 / 1023 | 158 / 941 | 176 / 1023 |
| 1MB | lte | L5-pq | 295 / 1119 | 315 / 1169 | 169 / 952 | 223 / 1019 | 169 / 952 | 223 / 1019 |
| 1MB | slow4g | L1-classical | 348 / 6085 | 348 / 5910 | 348 / 6009 | 348 / 5762 | 348 / 6009 | 348 / 5763 |
| 1MB | slow4g | L1-pq | 572 / 6271 | 619 / 6098 | 438 / 6100 | 443 / 5859 | 439 / 6100 | 443 / 5859 |
| 1MB | slow4g | L5-pq | 719 / 6407 | 743 / 6156 | 517 / 6178 | 520 / 5937 | 517 / 6178 | 521 / 5937 |
| 1MB | longhaul | L1-classical | 402 / 1619 | 402 / 2010 | 402 / 1239 | 402 / 1669 | 402 / 1239 | 402 / 1670 |
| 1MB | longhaul | L1-pq | 604 / 1821 | 706 / 2155 | 404 / 1241 | 440 / 1672 | 404 / 1241 | 439 / 1672 |
| 1MB | longhaul | L5-pq | 805 / 1837 | 861 / 2203 | 406 / 1243 | 488 / 1661 | 406 / 1243 | 488 / 1662 |
| 35KB | broadband | L1-classical | 63 / 95 | 63 / 137 | 63 / 66 | 63 / 106 | 63 / 65 | 63 / 107 |
| 35KB | broadband | L1-pq | 95 / 127 | 111 / 164 | 64 / 67 | 92 / 141 | 65 / 67 | 92 / 141 |
| 35KB | broadband | L5-pq | 126 / 157 | 137 / 169 | 67 / 70 | 109 / 136 | 67 / 70 | 110 / 137 |
| 35KB | lte | L1-classical | 145 / 231 | 145 / 300 | 145 / 169 | 145 / 217 | 145 / 169 | 145 / 217 |
| 35KB | lte | L1-pq | 225 / 309 | 260 / 367 | 158 / 182 | 176 / 255 | 158 / 182 | 176 / 255 |
| 35KB | lte | L5-pq | 295 / 375 | 315 / 388 | 169 / 193 | 223 / 277 | 169 / 193 | 222 / 277 |
| 35KB | slow4g | L1-classical | 348 / 618 | 348 / 682 | 348 / 528 | 348 / 528 | 348 / 528 | 348 / 528 |
| 35KB | slow4g | L1-pq | 572 / 830 | 619 / 855 | 438 / 619 | 443 / 624 | 438 / 619 | 443 / 624 |
| 35KB | slow4g | L5-pq | 719 / 941 | 743 / 926 | 517 / 697 | 520 / 701 | 517 / 697 | 520 / 701 |
| 35KB | longhaul | L1-classical | 402 / 604 | 402 / 809 | 402 / 405 | 402 / 565 | 402 / 405 | 402 / 565 |
| 35KB | longhaul | L1-pq | 604 / 806 | 706 / 993 | 404 / 407 | 439 / 597 | 404 / 407 | 439 / 597 |
| 35KB | longhaul | L5-pq | 805 / 1006 | 861 / 1070 | 406 / 409 | 488 / 619 | 406 / 409 | 488 / 619 |

## cpu

CPU time (µs) of the handshake, client and server, each pinned to its own core (`lan`, WebPKI chains, 1 KB): median and 90th percentile; the server's CPU for the whole connection; and the handshakes one server core completes per second at that median.

| suite | kex | cert | runs | client | client p90 | server | server p90 | server, connection | handshakes/core/s |
|---|---|---|---|---|---|---|---|---|---|
| L1-classical | X25519 | ed25519 | 500 | 678 | 1101 | 346 | 372 | 349 | 2890 |
| L1-classical-ecdsa | X25519 | ecdsa-p256 | 500 | 706 | 1590 | 360 | 383 | 361 | 2774 |
| L1-classical-rsa | X25519 | rsa-3072 | 500 | 733 | 1109 | 3277 | 3351 | 3280 | 305 |
| L1-pq-kex | X25519MLKEM768 | ed25519 | 500 | 740 | 1546 | 459 | 495 | 459 | 2179 |
| L1-pq-sig | X25519 | mldsa44 | 500 | 1275 | 1466 | 763 | 1122 | 784 | 1311 |
| L1-pq | X25519MLKEM768 | mldsa44 | 500 | 1283 | 1722 | 850 | 1316 | 863 | 1177 |
| L3-classical | P-384 | ecdsa-p384 | 500 | 3036 | 4011 | 1936 | 1988 | 1937 | 517 |
| L3-pq | X25519MLKEM768 | mldsa65 | 500 | 1546 | 2191 | 1117 | 1734 | 1141 | 895 |
| L5-classical | P-521 | ecdsa-p521 | 500 | 7421 | 8403 | 4527 | 4602 | 4532 | 221 |
| L5-pq | MLKEM1024 | mldsa87 | 500 | 2042 | 2510 | 1267 | 1829 | 1272 | 789 |
| L1-pq-mtc | X25519MLKEM768 | mldsa44-mtc | 500 | 1064 | 1422 | 734 | 1105 | 740 | 1362 |
| L5-pq-mtc | MLKEM1024 | mldsa87-mtc | 500 | 1150 | 1677 | 1018 | 1533 | 1020 | 983 |
| L3-pq-kex | X25519MLKEM768 | ecdsa-p384 | 500 | 1983 | 2976 | 1020 | 1056 | 1022 | 980 |
| L5-pq-kex | MLKEM1024 | ecdsa-p521 | 500 | 5091 | 5114 | 1883 | 1933 | 1885 | 531 |

## first-flight-parity

Copies against parity datagrams (the same number), each pair copies / parity: the ClientHello's datagrams and the first flight's (H / C); the predicted share of first flights from which the ClientHello cannot be completed (computed from the uplink's loss); handshakes over 900 ms (a probe timeout) or failed; handshakes over three round trips or failed (with loss on the uplink only, the ClientHello's repairs); the handshake's 99th percentile and median and the mean of completed handshakes (ms); parity runs in which the server rebuilt a ClientHello datagram; failed runs.

| path | loss | suite | strategies | H / C | unrecoverable (predicted) | > 900 ms | > 3 RTT | p99 | median | mean | rebuilt | failed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| broadband | bern5 | L1-pq | copies / parity | 2 / 4 | 0.50% / 0.048% | 0.0% / 0.2% | 19.0% / 20.6% | 342 / 349 | 64 / 64 | 73.0 / 73.0 | 8.8% | 0 / 0 |
| broadband | bern5 | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.02% / 0.000% | 0.0% / 0.0% | 23.8% / 17.4% | 343 / 342 | 64 / 64 | 76.3 / 72.2 | 9.8% | 0 / 0 |
| broadband | bern5 | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 0.75% / 0.009% | 0.0% / 0.0% | 21.4% / 21.0% | 401 / 372 | 65 / 65 | 80.2 / 76.8 | 14.8% | 0 / 0 |
| broadband | bern5 | L5-pq | copies / parity | 2 / 5 | 0.26% / 0.003% | 1.0% / 0.6% | 26.2% / 27.0% | 2109 / 407 | 66 / 66 | 184.9 / 150.6 | 9.2% | 0 / 0 |
| broadband | bern5 | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.6% / 0.8% | 26.2% / 28.0% | 407 / 373 | 66 / 66 | 155.6 / 197.2 | 11.6% | 0 / 0 |
| broadband | bern5 | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.03% / 0.000% | 1.0% / 1.2% | 30.2% / 30.0% | 5810 / 1913 | 67 / 67 | 207.4 / 173.9 | 13.6% | 0 / 0 |
| broadband | ge3 | L1-pq | copies / parity | 2 / 4 | 1.80% / 1.792% | 1.0% / 2.2% | 9.0% / 9.8% | 1095 / 1096 | 34 / 34 | 71.2 / 75.2 | 2.0% | 0 / 1 |
| broadband | ge3 | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.81% / 0.802% | 0.8% / 0.8% | 7.6% / 7.6% | 328 / 716 | 34 / 34 | 58.6 / 60.3 | 2.6% | 0 / 0 |
| broadband | ge3 | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 1.54% / 1.510% | 0.6% / 2.0% | 7.8% / 8.2% | 287 / 1095 | 35 / 35 | 69.6 / 82.0 | 3.2% | 0 / 0 |
| broadband | ge3 | L5-pq | copies / parity | 2 / 5 | 1.35% / 1.199% | 2.0% / 2.6% | 10.6% / 10.4% | 3125 / 3094 | 37 / 36 | 215.4 / 195.5 | 3.0% | 0 / 1 |
| broadband | ge3 | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.16% / 0.161% | 2.2% / 1.6% | 7.4% / 7.8% | 1126 / 1403 | 37 / 37 | 157.7 / 205.9 | 2.6% | 0 / 0 |
| broadband | ge3 | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.38% / 0.307% | 2.0% / 0.8% | 9.0% / 7.2% | 1630 / 303 | 37 / 37 | 82.9 / 63.8 | 2.4% | 0 / 0 |
| broadband | bern10-up | L1-pq | copies / parity | 2 / 4 | 1.99% / 0.370% | 0.0% / 0.0% | 1.6% / 0.0% | 127 / 64 | 34 / 34 | 37.9 / 35.6 | 18.8% | 0 / 0 |
| broadband | bern10-up | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.20% / 0.006% | 0.0% / 0.0% | 0.2% / 0.0% | 65 / 65 | 35 / 35 | 48.6 / 48.5 | 19.6% | 0 / 0 |
| broadband | bern10-up | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 2.97% / 0.127% | 0.0% / 0.2% | 2.6% / 0.2% | 143 / 65 | 35 / 35 | 51.5 / 49.6 | 24.6% | 0 / 0 |
| broadband | bern10-up | L5-pq | copies / parity | 2 / 5 | 1.10% / 0.046% | 0.0% / 0.0% | 1.0% / 0.0% | 157 / 66 | 37 / 37 | 48.9 / 48.0 | 19.2% | 0 / 0 |
| broadband | bern10-up | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 66 / 66 | 64 / 64 | 54.9 / 55.8 | 16.4% | 0 / 0 |
| broadband | bern10-up | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.21% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 67 / 67 | 65 / 65 | 56.1 / 56.0 | 25.0% | 0 / 0 |

## first-flight-parity-paths

Copies against parity datagrams (the same number), each pair copies / parity: the ClientHello's datagrams and the first flight's (H / C); the predicted share of first flights from which the ClientHello cannot be completed (computed from the uplink's loss); handshakes over 900 ms (a probe timeout) or failed; handshakes over three round trips or failed (with loss on the uplink only, the ClientHello's repairs); the handshake's 99th percentile and median and the mean of completed handshakes (ms); parity runs in which the server rebuilt a ClientHello datagram; failed runs.

| path | loss | suite | strategies | H / C | unrecoverable (predicted) | > 900 ms | > 3 RTT | p99 | median | mean | rebuilt | failed |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| lte | bern10-up | L1-pq | copies / parity | 2 / 4 | 1.99% / 0.370% | 0.0% / 0.0% | 2.2% / 0.2% | 364 / 149 | 86 / 86 | 94.3 / 91.0 | 20.6% | 0 / 0 |
| lte | bern10-up | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.20% / 0.006% | 0.0% / 0.0% | 0.0% / 0.0% | 151 / 151 | 87 / 145 | 115.3 / 116.9 | 19.6% | 0 / 0 |
| lte | bern10-up | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 2.97% / 0.127% | 0.0% / 0.2% | 2.6% / 0.2% | 339 / 152 | 87 / 87 | 121.1 / 121.7 | 28.2% | 0 / 0 |
| lte | bern10-up | L5-pq | copies / parity | 2 / 5 | 1.10% / 0.046% | 0.0% / 0.0% | 1.0% / 0.0% | 366 / 155 | 98 / 98 | 121.1 / 119.8 | 18.0% | 0 / 0 |
| lte | bern10-up | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 155 / 153 | 147 / 147 | 129.0 / 130.6 | 18.0% | 0 / 0 |
| lte | bern10-up | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.21% / 0.000% | 0.0% / 0.0% | 0.4% / 0.0% | 157 / 153 | 148 / 148 | 131.6 / 129.9 | 23.2% | 0 / 0 |
| lte | bern5-up | L1-pq | copies / parity | 2 / 4 | 0.50% / 0.048% | 0.0% / 0.0% | 0.2% / 0.0% | 148 / 148 | 86 / 86 | 87.1 / 86.7 | 8.0% | 0 / 0 |
| lte | bern5-up | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.02% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 148 / 149 | 86 / 86 | 102.9 / 102.4 | 9.0% | 0 / 0 |
| lte | bern5-up | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 0.75% / 0.009% | 0.0% / 0.0% | 0.6% / 0.0% | 150 / 149 | 87 / 87 | 102.9 / 102.7 | 14.2% | 0 / 0 |
| lte | bern5-up | L5-pq | copies / parity | 2 / 5 | 0.26% / 0.003% | 0.0% / 0.0% | 0.4% / 0.0% | 155 / 155 | 97 / 97 | 111.3 / 112.2 | 12.4% | 0 / 0 |
| lte | bern5-up | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 152 / 151 | 98 / 98 | 117.4 / 117.8 | 8.2% | 0 / 0 |
| lte | bern5-up | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.03% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 153 / 153 | 99 / 98 | 119.4 / 115.7 | 14.4% | 0 / 0 |
| longhaul | bern10-up | L1-pq | copies / parity | 2 / 4 | 1.99% / 0.370% | 0.2% / 0.2% | 3.0% / 0.2% | 806 / 403 | 203 / 203 | 226.2 / 213.0 | 17.0% | 0 / 0 |
| longhaul | bern10-up | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.20% / 0.006% | 0.2% / 0.0% | 0.2% / 0.0% | 403 / 403 | 204 / 204 | 300.1 / 297.8 | 17.6% | 0 / 0 |
| longhaul | bern10-up | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 2.97% / 0.127% | 1.4% / 0.0% | 2.8% / 0.0% | 1005 / 404 | 402 / 204 | 321.8 / 286.8 | 23.6% | 0 / 0 |
| longhaul | bern10-up | L5-pq | copies / parity | 2 / 5 | 1.10% / 0.046% | 0.8% / 0.0% | 0.8% / 0.0% | 406 / 405 | 206 / 206 | 289.3 / 292.8 | 23.0% | 0 / 0 |
| longhaul | bern10-up | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 405 / 405 | 403 / 403 | 337.5 / 332.4 | 17.2% | 0 / 0 |
| longhaul | bern10-up | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.21% / 0.000% | 0.4% / 0.0% | 0.4% / 0.0% | 405 / 405 | 403 / 403 | 334.6 / 333.3 | 28.8% | 0 / 0 |
| longhaul | bern5-up | L1-pq | copies / parity | 2 / 4 | 0.50% / 0.048% | 0.2% / 0.0% | 0.6% / 0.0% | 403 / 205 | 203 / 203 | 210.6 / 205.0 | 9.8% | 0 / 0 |
| longhaul | bern5-up | L1-pq | copies-3 / parity-3 | 2 / 6 | 0.02% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 403 / 403 | 203 / 203 | 258.3 / 258.0 | 11.0% | 0 / 0 |
| longhaul | bern5-up | L1-pq | keyshares-3 / keyshares-parity-3 | 3 / 6 | 0.75% / 0.009% | 0.6% / 0.0% | 0.6% / 0.0% | 403 / 403 | 204 / 204 | 254.6 / 262.9 | 16.8% | 0 / 0 |
| longhaul | bern5-up | L5-pq | copies / parity | 2 / 5 | 0.26% / 0.003% | 0.0% / 0.0% | 0.0% / 0.0% | 405 / 405 | 206 / 206 | 251.6 / 252.4 | 11.0% | 0 / 0 |
| longhaul | bern5-up | L5-pq | copies-3 / parity-3 | 2 / 10 | 0.00% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 405 / 405 | 206 / 206 | 288.7 / 288.8 | 11.6% | 0 / 0 |
| longhaul | bern5-up | L5-pq | keyshares-3 / keyshares-parity-3 | 3 / 10 | 0.03% / 0.000% | 0.0% / 0.0% | 0.0% / 0.0% | 405 / 405 | 206 / 206 | 285.0 / 284.9 | 12.0% | 0 / 0 |

## stall-fix

Patched quiche (branch pq-quic-fixes), bare chains, wan-50ms, 1 KB, L1-pq, L3-pq and L5-pq pooled. Stalled: 20 or more client probes, failed or completed late (95% Wilson interval). p99 handshake with failed runs as the slowest; median handshake per suite (L1 / L3 / L5-pq).

| loss | knobs | runs | failed | stalled | stalled % | p99 handshake | median handshake |
|---|---|---|---|---|---|---|---|
| bern5 | strict | 1800 | 5 | 7 | 0.39% [0.19, 0.80] | 1435 | 103 / 153 / 154 |
| bern5 | strict-losstimer | 1800 | 56 | 75 | 4.17% [3.34, 5.19] | >20 s | 103 / 153 / 154 |
| bern5 | strict-stallfix | 1800 | 0 | 0 | 0.00% [0.00, 0.21] | 1403 | 103 / 153 / 154 |
| bern5 | strict-recoveryfixes | 1800 | 0 | 0 | 0.00% [0.00, 0.21] | 1297 | 103 / 153 / 154 |
| bern5 | strict-fixes-1472 | 1800 | 0 | 0 | 0.00% [0.00, 0.21] | 1404 | 102 / 104 / 153 |
| bern10 | strict | 1800 | 16 | 33 | 1.83% [1.31, 2.56] | 15513 | 211 / 254 / 258 |
| bern10 | strict-losstimer | 1800 | 110 | 169 | 9.39% [8.13, 10.82] | >20 s | 159 / 210 / 247 |
| bern10 | strict-stallfix | 1800 | 1 | 1 | 0.06% [0.01, 0.31] | 3160 | 209 / 254 / 262 |
| bern10 | strict-recoveryfixes | 1800 | 1 | 1 | 0.06% [0.01, 0.31] | 3109 | 160 / 210 / 253 |
| bern10 | strict-fixes-1472 | 1800 | 1 | 1 | 0.06% [0.01, 0.31] | 3203 | 159 / 160 / 211 |

## ngtcp2

The same client against quiche's server (strict: quiche's defaults) and ngtcp2's (unmodified: its defaults, padding to the table at factor 3, Retry). Per cell: median handshake, the datagrams of the server's flight, and the round trips observed (the model's in brackets; ngtcp2's window 12000 bytes).

| network | suite | strict | ngtcp2 | ngtcp2-padded-3 | ngtcp2-retry |
|---|---|---|---|---|---|
| broadband | L1-classical | 32 ms, 2 dg, 1 RTT (1) | 32 ms, 2 dg, 1 RTT (1) | 32 ms, 2 dg, 1 RTT (1) | 63 ms, 3 dg, 2 RTT (2) |
| broadband | L1-pq-kex | 32 ms, 4 dg, 1 RTT (1) | 33 ms, 4 dg, 1 RTT (1) | 33 ms, 4 dg, 1 RTT (1) | 63 ms, 6 dg, 2 RTT (2) |
| broadband | L1-pq | 64 ms, 18 dg, 2 RTT (2) | 65 ms, 17 dg, 2 RTT (2) | 67 ms, 17 dg, 2 RTT (2) | 98 ms, 19 dg, 3 RTT (3) |
| broadband | L3-pq | 94 ms, 25 dg, 3 RTT (3) | 95 ms, 22 dg, 3 RTT (3) | 68 ms, 22 dg, 2 RTT (2) | 99 ms, 24 dg, 3 RTT (3) |
| broadband | L5-pq | 95 ms, 36 dg, 3 RTT (3) | 99 ms, 30 dg, 3 RTT (3) | 76 ms, 30 dg, 2 RTT (2) | 106 ms, 32 dg, 3 RTT (3) |
| lte | L1-classical | 73 ms, 2 dg, 1 RTT (1) | 74 ms, 2 dg, 1 RTT (1) | 74 ms, 2 dg, 1 RTT (1) | 145 ms, 3 dg, 2 RTT (2) |
| lte | L1-pq-kex | 75 ms, 4 dg, 1 RTT (1) | 75 ms, 4 dg, 1 RTT (1) | 75 ms, 4 dg, 1 RTT (1) | 147 ms, 6 dg, 2 RTT (2) |
| lte | L1-pq | 153 ms, 18 dg, 2 RTT (2) | 154 ms, 17 dg, 2 RTT (2) | 154 ms, 17 dg, 2 RTT (2) | 226 ms, 19 dg, 3 RTT (3) |
| lte | L3-pq | 217 ms, 26 dg, 3 RTT (3) | 218 ms, 22 dg, 3 RTT (3) | 158 ms, 22 dg, 2 RTT (2) | 231 ms, 24 dg, 3 RTT (3) |
| lte | L5-pq | 223 ms, 36 dg, 3 RTT (3) | 227 ms, 30 dg, 3 RTT (3) | 176 ms, 30 dg, 2 RTT (2) | 248 ms, 32 dg, 3 RTT (3) |
| slow4g | L1-classical | 175 ms, 2 dg, 1 RTT (1) | 177 ms, 2 dg, 1 RTT (1) | 177 ms, 2 dg, 1 RTT (1) | 341 ms, 3 dg, 2 RTT (2) |
| slow4g | L1-pq-kex | 194 ms, 4 dg, 1 RTT (1) | 196 ms, 4 dg, 1 RTT (1) | 196 ms, 4 dg, 1 RTT (1) | 361 ms, 6 dg, 2 RTT (2) |
| slow4g | L1-pq | 407 ms, 18 dg, 2 RTT (2) | 410 ms, 17 dg, 2 RTT (2) | 382 ms, 17 dg, 2 RTT (2) | 553 ms, 19 dg, 3 RTT (3) |
| slow4g | L3-pq | 507 ms, 26 dg, 2 RTT (3) | 512 ms, 22 dg, 2 RTT (3) | 414 ms, 22 dg, 2 RTT (2) | 586 ms, 24 dg, 3 RTT (3) |
| slow4g | L5-pq | 555 ms, 36 dg, 2 RTT (3) | 556 ms, 29 dg, 2 RTT (3) | 463 ms, 30 dg, 2 RTT (2) | 630 ms, 31 dg, 3 RTT (3) |
| longhaul | L1-classical | 201 ms, 2 dg, 1 RTT (1) | 202 ms, 2 dg, 1 RTT (1) | 202 ms, 2 dg, 1 RTT (1) | 402 ms, 3 dg, 2 RTT (2) |
| longhaul | L1-pq-kex | 202 ms, 3 dg, 1 RTT (1) | 202 ms, 4 dg, 1 RTT (1) | 202 ms, 4 dg, 1 RTT (1) | 402 ms, 6 dg, 2 RTT (2) |
| longhaul | L1-pq | 403 ms, 16 dg, 2 RTT (2) | 404 ms, 18 dg, 2 RTT (3) | 420 ms, 17 dg, 2 RTT (2) | 621 ms, 19 dg, 3 RTT (3) |
| longhaul | L3-pq | 603 ms, 23 dg, 3 RTT (3) | 604 ms, 22 dg, 3 RTT (3) | 421 ms, 22 dg, 2 RTT (2) | 621 ms, 24 dg, 3 RTT (3) |
| longhaul | L5-pq | 604 ms, 33 dg, 3 RTT (3) | 633 ms, 30 dg, 3 RTT (3) | 471 ms, 30 dg, 2 RTT (2) | 672 ms, 32 dg, 3 RTT (3) |

## ngtcp2-loss

quiche's server (strict) against ngtcp2's (unmodified, its defaults), bare chains, wan-50ms, 1 KB, L1-pq, L3-pq and L5-pq pooled. Stalled: 20 or more client probes, failed or completed late (95% Wilson interval). p99 handshake with failed runs as the slowest; median handshake per suite (L1 / L3 / L5-pq).

| loss | knobs | runs | failed | stalled | stalled % | p99 handshake | median handshake |
|---|---|---|---|---|---|---|---|
| bern5 | strict | 1800 | 7 | 9 | 0.50% [0.26, 0.95] | 1353 | 103 / 153 / 154 |
| bern5 | ngtcp2 | 1800 | 0 | 0 | 0.00% [0.00, 0.21] | 1153 | 110 / 153 / 204 |
| bern10 | strict | 1800 | 22 | 35 | 1.94% [1.40, 2.69] | >20 s | 253 / 256 / 258 |
| bern10 | ngtcp2 | 1800 | 0 | 1 | 0.06% [0.01, 0.31] | 2217 | 160 / 211 / 258 |
