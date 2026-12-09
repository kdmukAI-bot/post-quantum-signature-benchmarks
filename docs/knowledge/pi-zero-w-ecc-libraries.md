# Elliptic-curve speed on the Pi Zero W: which library for which op

Round 5 timed ECDSA over P-521 and secp256k1, and BIP340 signatures over secp256k1, on a
Raspberry Pi Zero W (BCM2835, one ARM1176JZF-S core at 1,000 MHz, 32-bit SeedSigner OS)
with the SeedSigner app stopped. Four libraries took part: mbedTLS 3.6.6, libsecp256k1
0.8.0, and wolfSSL 5.9.4 (P-521 only), all compiled into the harness, and the image's own
OpenSSL 3.4.1. All figures below are medians of 100 runs.

## No one library is fastest at everything

| Op | Fastest library and build | Median |
|---|---|---|
| secp256k1 key generation | libsecp256k1, default tables | 0.97 ms |
| secp256k1 ECDSA signing | libsecp256k1, default tables | 1.13 ms |
| secp256k1 ECDSA verification | libsecp256k1, default tables | 1.88 ms |
| BIP340 signing | libsecp256k1, default tables | 1.05 ms |
| BIP340 verification | libsecp256k1, default tables | 1.90 ms |
| P-521 key generation | wolfSSL, ARM assembly | 11.7 ms |
| P-521 signing | wolfSSL, ARM assembly | 16.1 ms |
| P-521 verification | wolfSSL, ARM assembly | 25.2 ms |

Among the other two libraries, tuned mbedTLS is 3 to 4 times faster than OpenSSL at P-521
key generation and signing, while OpenSSL is faster at verification (58 ms against 83 ms).
wolfSSL beats both at every P-521 op: 1.5 times faster than tuned mbedTLS at signing, and
2.3 times faster than OpenSSL at verification.

## wolfSSL's P-521 code: the fastest, and its assembly runs on ARMv6

wolfSSL's single-precision (SP) code has a P-521 implementation of its own, separate from
its generic big-number code, in several flavors. The ARM flavor, `sp_arm32.c`, is inline
assembly with paths for each ARM architecture level: built with `WOLFSSL_ARM_ARCH` below 7
(the harness passes the compiler's `__ARM_ARCH`, which is 6 in the Pi Zero SDK), it avoids
the ARMv7 instructions that keep libsecp256k1's assembly off this core. The harness builds
it from a minimal settings file (`harness/common/ecc/pqb_wolfssl_settings.h`: only P-521
ECDSA, SHA-512, and RFC 6979 nonces, with wolfSSL's default timing resistance).

| P-521 op | mbedTLS, tuned | OpenSSL 3.4.1 | wolfSSL, ARM assembly |
|---|---|---|---|
| Key generation | 18.6 ms | 72.5 ms | 11.7 ms |
| Signing | 23.9 ms | 78.7 ms | 16.1 ms |
| Verification | 82.8 ms | 58.3 ms | 25.2 ms |

Every signature matches the RFC 6979 signature that OpenSSL computes on the host for the
same key and digest.

## libsecp256k1's ARM assembly does not run on this core

libsecp256k1's only 32-bit ARM assembly, `src/asm/field_10x26_arm.s`, uses `movw` and
`ubfx`. Both are ARMv6T2 instructions, and the ARM1176 implements ARMv6 without Thumb-2,
so the assembly cannot be used here. The builds measured above compile the portable C
field code, which is still 6 to 10 times faster, op for op, than the next-best secp256k1
option measured (tuned mbedTLS for key generation and signing, OpenSSL for verification).

## mbedTLS: two speed settings, and a custom config drops one of them

`MBEDTLS_HAVE_ASM` selects the ARMv6 multiply-accumulate loop (`UMAAL`) in `bn_mul.h`, and
`MBEDTLS_ECP_FIXED_POINT_OPTIM` adds static precomputed tables for each curve's base
point. Stock mbedTLS turns both on: `mbedtls_config.h` defines `MBEDTLS_HAVE_ASM`, and
`ecp.h` sets `MBEDTLS_ECP_FIXED_POINT_OPTIM` to 1 when the config leaves it undefined. A
build that supplies its own `MBEDTLS_CONFIG_FILE` replaces `mbedtls_config.h` entirely, so
it loses the assembly unless it defines `MBEDTLS_HAVE_ASM` itself; the fixed-point tables
stay unless it sets the option to 0. The harness's portable-C level turns both off on
purpose (`harness/common/ecc/pqb_mbedtls_config.h`), and `ECC_ASM=1 ECC_FIXED=1` turns
them back on.

| mbedTLS op | Portable C | Assembly and fixed-point tables |
|---|---|---|
| P-521 key generation | 69.0 ms | 18.6 ms |
| P-521 signing | 73.7 ms | 23.9 ms |
| P-521 verification | 146 ms | 82.8 ms |
| secp256k1 signing | 27.3 ms | 10.3 ms |
| secp256k1 verification | 54.1 ms | 37.2 ms |

To check that a build really uses the assembly, disassemble `bignum_core.o` and look for
`umaal`; a build without `MBEDTLS_HAVE_ASM` has none.

A wider window (`MBEDTLS_ECP_WINDOW_SIZE` 6; the default is 4) on top of both settings did
not help: P-521 signing took 24.9 ms (23.9 ms without it) and verification 83.5 ms (82.8
ms).

## libsecp256k1's table sizes: keep the defaults

libsecp256k1 lets the build choose the size of its signing table (the comb settings
`COMB_BLOCKS` and `COMB_TEETH`) and its verification table (`ECMULT_WINDOW_SIZE`). The Pi
Zero W has a 16 KB data cache, so smaller tables looked worth trying. Neither smaller nor
larger tables helped:

| Signing table | ECDSA signing | BIP340 signing |
|---|---|---|
| 2 KiB (2 blocks, 5 teeth) | 1.22 ms | 1.14 ms |
| 22 KiB (11 blocks, 6 teeth, the default) | 1.13 ms | 1.05 ms |
| 86 KiB (43 blocks, 6 teeth) | 1.20 ms | 1.11 ms |

| Verification window | ECDSA verification | BIP340 verification |
|---|---|---|
| 8 | 2.04 ms | 2.06 ms |
| 11 | 1.94 ms | 1.97 ms |
| 15 (the default) | 1.88 ms | 1.90 ms |

The 86 KiB signing table costs about 6% here. On the ESP32-P4 the same table doubled
signing time (see `esp32-p4-ecc-mpi-accelerator-and-tables.md`), so a table setting that
is harmless on one board can be costly on another.
