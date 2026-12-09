# Elliptic-curve speed on the Pi Zero 2 W: which library for which op

Round 5 timed ECDSA over P-521 and secp256k1, and BIP340 signatures over secp256k1, on a
Raspberry Pi Zero 2 W (one Cortex-A53 core at 1,000 MHz, 32-bit SeedSigner OS) with the
SeedSigner app stopped. The libraries and builds are those of the Pi Zero W
(`pi-zero-w-ecc-libraries.md`): mbedTLS 3.6.6, libsecp256k1 0.8.0, and wolfSSL 5.9.4,
compiled into the harness with the `sdk-pi02w` cross-compiler, and the image's own
OpenSSL 3.4.1. All figures below are medians of 100 runs.

## Fastest per op

| Op | Fastest library and build | Median |
|---|---|---|
| secp256k1 key generation | libsecp256k1, ARM assembly, 86 KiB signing table | 0.34 ms |
| secp256k1 ECDSA signing | libsecp256k1, ARM assembly, 86 KiB signing table | 0.40 ms |
| secp256k1 ECDSA verification | libsecp256k1, ARM assembly | 0.70 ms |
| BIP340 signing | libsecp256k1, ARM assembly, 86 KiB signing table | 0.35 ms |
| BIP340 verification | libsecp256k1, ARM assembly | 0.70 ms |
| P-521 key generation | wolfSSL, ARM assembly | 5.11 ms |
| P-521 signing | wolfSSL, ARM assembly | 7.78 ms |
| P-521 verification | wolfSSL, ARM assembly | 16.8 ms |

The ranking matches the Pi Zero W's, at the same clock and about twice the speed: 16.1 ms
for wolfSSL's P-521 signing there, 7.78 ms here.

## libsecp256k1's ARM assembly runs here, and the library calls it experimental

libsecp256k1's `src/asm/field_10x26_arm.s` replaces the C field multiplication and
squaring. It needs instructions the Pi Zero W's ARMv6 core lacks, but the A53 runs them
in 32-bit state. The library marks the assembly experimental: its CMake build refuses
`SECP256K1_ASM=arm32` unless `SECP256K1_EXPERIMENTAL=ON` is also set, and `configure`
lists `--with-asm=arm32` as experimental. The harness compiles the file directly and
defines `USE_EXTERNAL_ASM=1` (`harness/linux/Makefile`, `SECP_ASM=arm32`). Its outputs
match the host references in every run.

| libsecp256k1 op | C, default tables | Assembly, default tables | Assembly, 86 KiB signing table |
|---|---|---|---|
| ECDSA signing | 0.47 ms | 0.41 ms | 0.40 ms |
| ECDSA verification | 0.89 ms | 0.70 ms | not timed |
| BIP340 signing | 0.42 ms | 0.36 ms | 0.35 ms |

Table sizes behave as on the Pi Zero W: the 2 KiB signing table is slower (0.55 ms for
ECDSA signing in C), and verification windows 8 and 11 are slower than the default 15
(0.96 and 0.92 ms against 0.89 ms in C).

## P-521: wolfSSL first, then mbedTLS for signing and OpenSSL for verification

| P-521 op | wolfSSL, ARM assembly | mbedTLS, assembly and fixed-point tables | OpenSSL 3.4.1 |
|---|---|---|---|
| Key generation | 5.11 ms | 11.8 ms | 43.4 ms |
| Signing | 7.78 ms | 15.2 ms | 46.3 ms |
| Verification | 16.8 ms | 53.8 ms | 34.0 ms |

OpenSSL cannot use its dedicated P-521 code on this image. That code (`ecp_nistp521.c`)
needs 64-bit words with a 128-bit product type, and the 32-bit sysroot's
`openssl/configuration.h` defines `OPENSSL_NO_EC_NISTP_64_GCC_128`, so P-521 runs
OpenSSL's generic Montgomery arithmetic with its 32-bit ARM big-number assembly. A
64-bit build of the OS would let OpenSSL and the other libraries use 64-bit code, which
was not measured; the figures above hold for the 32-bit image only.

As on the Pi Zero W, a wider mbedTLS window (`MBEDTLS_ECP_WINDOW_SIZE` 6; the default
is 4) made no real difference: P-521 signing took 15.3 ms (15.2 ms without it) and
verification 53.5 ms (53.8 ms).
