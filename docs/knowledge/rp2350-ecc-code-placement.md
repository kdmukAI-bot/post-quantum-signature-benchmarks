# Elliptic-curve speed on the RP2350: run the code from SRAM

Round 5 timed ECDSA over P-521 and secp256k1, and BIP340 signatures over secp256k1, on an
RP2350 (one Cortex-M33 at 150 MHz, Pico SDK 2.3.1) with mbedTLS 3.6.6, libsecp256k1 0.8.0,
and wolfSSL 5.9.4. The chip has no public-key accelerator. Code and tables normally run in
place from flash, at 50 MHz behind a 16 KB cache, and that limits these libraries more
than arithmetic does. All figures are means of 100 runs.

## What moving the code to SRAM does

Both columns use mbedTLS's assembly and precomputed tables and wolfSSL's Cortex-M
assembly, at -O2. They differ only in placement: the second runs all of the elliptic-curve
code, and reads libsecp256k1's 22 KiB signing table, from SRAM. The other tables stay in
flash.

| Op | Code in flash | Code in SRAM |
|---|---|---|
| P-521 signing (mbedTLS) | 213 ms | 156 ms |
| P-521 signing (wolfSSL) | 267 ms | 166 ms |
| P-521 verification (mbedTLS) | 664 ms | 516 ms |
| P-521 verification (wolfSSL) | 433 ms | 127 ms |
| ECDSA signing, secp256k1 (libsecp256k1) | 15.8 ms | 4.8 ms |
| ECDSA verification, secp256k1 (libsecp256k1) | 8.5 ms | 7.3 ms |

For libsecp256k1's signing, the table alone accounts for most of the gain: with only the
table in SRAM, signing takes 6.5 ms. Compiling at -O3 then takes off up to about another
8%, and gives the fastest build for every op (mbedTLS P-521 signing 144 ms, wolfSSL P-521
verification 123 ms).

The price is SRAM: the build lowers the FreeRTOS heap from 400 to 200 KiB
(`PQB_ECC_SRAM=code` in `harness/pico/CMakeLists.txt`).

## wolfSSL's signing table is still in flash

With its code in SRAM, wolfSSL takes longer to sign with P-521 (164 ms) or make a key (148
ms) than to verify (123 ms). On the ESP32 chips, verification is the slowest of the three.
The difference is how it reads its table of precomputed base-point multiples (`p521_table`
in `sp_cortexm.c`: 256 entries, 34 KiB). Signing and key generation use a secret scalar, so
each of the 66 lookups reads the whole table. That is about 2.2 MiB per operation, and a
table larger than the 16 KB cache is read from flash every time: at least 90 ms at the 25
MB/s that four data lines at 50 MHz can deliver. Verification passes `ct=0` and reads one
entry per lookup.

`PQB_ECC_SRAM=code` moves code and libsecp256k1's table, not this one. Moving it as well
(`PQB_ECC_WOLF_TABLE_SRAM=1`, 34,816 bytes more SRAM) took wolfSSL's P-521 signing from
164 to 62 ms and key generation from 148 to 45 ms (100 runs each at -O3, outputs
unchanged), which makes wolfSSL the faster P-521 signer here (mbedTLS: 144 ms).
Verification does not change.

`scripts/rp2350_ram.py` reports how much SRAM each library's code takes in the fastest
build. It reads that build's object files (`ecc_all.o` and
`CMakeFiles/pqb_ecc_parts.dir/`) as well as its ELF, so it needs the whole build folder,
not just the final outputs.

## With code in flash, unrelated changes move mbedTLS's times

mbedTLS's secp256k1 verification took 334 ms in one build from flash, 259 ms in a build
that changed only libsecp256k1's table size, and 380 ms in one that only added wolfSSL.
mbedTLS uses neither. The likely cause is where the linker happens to place the hot
functions in the 16 KB cache.

Rule: do not read a difference between two flash builds on this chip as the effect of the
option that changed. Compare builds with the hot code in SRAM.
