# Elliptic-curve speed on the ESP32-P4: the big-number accelerator and table sizes

Round 5 timed ECDSA over P-521 and secp256k1 with ESP-IDF v5.5.5's mbedTLS 3.6.6, and
ECDSA and BIP340 signatures with libsecp256k1 0.8.0, on an ESP32-P4 (silicon v3.2, 400
MHz, one core). Two settings behave the opposite way from what their names suggest.

## ESP-IDF's default big-number acceleration slows ECC down

`CONFIG_MBEDTLS_HARDWARE_MPI=y` (the default) sends every multi-word
`mbedtls_mpi_mul_mpi()` call to the RSA/MPI accelerator. Elliptic-curve arithmetic makes
many small multiplications (256 or 521 bits), and the per-call setup costs more than the
multiplication saves. With the hardware ECC and ECDSA units out of the picture (they cover
only P-192, P-256, and P-384, and ESP-IDF falls back to software for other curves),
turning the accelerator off made every mbedTLS op faster. Medians, n=100:

| mbedTLS op | ESP-IDF defaults (accelerator on, interrupts) | All cryptography hardware off | Accelerator on, polled, fixed-point tables | Accelerator off, fixed-point tables |
|---|---|---|---|---|
| P-521 signing | 211 ms | 170 ms | 76 ms | 65 ms |
| P-521 verification | 420 ms | 336 ms | 285 ms | 231 ms |
| secp256k1 signing | 102 ms | 65 ms | 39 ms | 26 ms |

The last two columns differ only in the accelerator setting, so they are the clean
comparison. Polling (`CONFIG_MBEDTLS_MPI_USE_INTERRUPT=n`) narrows the gap but does not
close it.

Rule: for elliptic-curve work on the ESP32-P4 through mbedTLS, turn
`CONFIG_MBEDTLS_HARDWARE_MPI` off, and turn `CONFIG_MBEDTLS_ECP_FIXED_POINT_OPTIM` on
(mbedTLS then uses its built-in precomputed tables for multiples of the base point, which
more than halves key generation and signing). The accelerator may still pay off for RSA,
whose numbers are 2048 bits and more; that was not measured here.

## libsecp256k1's larger signing table is slower here

libsecp256k1 signs with a precomputed comb table whose size is set by `COMB_BLOCKS` and
`COMB_TEETH`. The library's default (11, 6) is a 22 KiB table; (43, 6) is an 86 KiB table
meant to be faster. On the ESP32-P4, the larger table more than doubled signing time:
ECDSA signing went from 2.28 ms to 4.95 ms, BIP340 signing from 1.99 ms to 4.49 ms. The
tables live in flash, and the likely cause is cache misses on the larger table (not
confirmed).

Rule: keep libsecp256k1's default comb table on the ESP32-P4. Measure before assuming that
a table setting meant for desktop machines helps on a chip that reads its tables through a
flash cache.

## Binary layout moves verification time a little

libsecp256k1's verification code was identical in the builds above, yet its median rose
from 4.47 ms to 5.00 ms in the builds with the larger signing table and the mbedTLS
changes. Verification reads 1 MiB of tables from flash (the default `ECMULT_WINDOW_SIZE`
of 15), so changes elsewhere in the image can shift its cache behavior. Compare
verification times across builds with that in mind.

## Internal RAM, a larger cache, and a wider mbedTLS window barely help

Two further builds started from the fastest mbedTLS configuration above (accelerator off,
fixed-point tables on) and kept libsecp256k1's default signing table. Both added three
changes: the 256 KB L2 cache (`CONFIG_CACHE_L2_CACHE_256KB`; the default is 128 KB),
mbedTLS's `MBEDTLS_ECP_WINDOW_SIZE` at 6 (the default 4 caps P-521's comb for the public
key at 4 bits instead of 5), and libsecp256k1's code and signing table, with mbedTLS's
big-number and curve code, in internal RAM (ESP-IDF linker fragments with `noflash`;
`harness/esp-idf/main/pqb_ecc_iram.lf`). The second build also moved libsecp256k1's
verification tables into internal RAM, at `ECMULT_WINDOW_SIZE` 12 (128 KiB), since the
default 15 (1 MiB) does not fit. Medians, n=100:

| Op | Before | RAM, cache, window 6 | Same, verification tables in RAM |
|---|---|---|---|
| P-521 signing (mbedTLS) | 64.7 ms | 64.1 ms | 64.1 ms |
| P-521 verification (mbedTLS) | 231.3 ms | 227.7 ms | 227.8 ms |
| secp256k1 signing (mbedTLS) | 25.7 ms | 25.6 ms | 25.6 ms |
| ECDSA signing (libsecp256k1) | 2.28 ms | 2.27 ms | 2.27 ms |
| ECDSA verification (libsecp256k1) | 4.47 ms | 4.38 ms | 4.47 ms |

"Before" is the accelerator-off, fixed-point build for mbedTLS and the default-table
builds for libsecp256k1. Every change is within 2%: with the default tables, these ops are
limited by arithmetic, not by flash reads, on this chip. A 128 KiB verification table in
RAM runs no faster than the full 1 MiB table read through the cache.

## The ESP32-S3 shows the same pattern

The same four sdkconfig sets on the Waveshare ESP32-S3 Touch LCD 2 (240 MHz, one core,
libsecp256k1 at its default tables in every build) give the same ranking. Medians, n=100:

| mbedTLS op | ESP-IDF defaults (accelerator on, interrupts) | All cryptography hardware off | Accelerator on, polled, fixed-point tables | Accelerator off, fixed-point tables |
|---|---|---|---|---|
| P-521 signing | 300 ms | 277 ms | 113 ms | 107 ms |
| P-521 verification | 595 ms | 545 ms | 409 ms | 378 ms |
| secp256k1 signing | 158 ms | 114 ms | 61 ms | 46 ms |

The rule above applies to the ESP32-S3 as well. libsecp256k1 does not use the accelerator
and was unaffected: 8.8 ms for ECDSA signing and 17.2 ms for verification in every build.

## wolfSSL's P-521 code: fastest on the ESP32-P4, mixed on the ESP32-S3

wolfSSL 5.9.4 has portable C written for P-521 (its SP code, `sp_c32.c`). Means, n=100,
against mbedTLS's fastest build on each chip:

| P-521 op | ESP32-P4, wolfSSL | ESP32-P4, mbedTLS | ESP32-S3, wolfSSL | ESP32-S3, mbedTLS |
|---|---|---|---|---|
| Key generation | 39.0 ms | 50.4 ms | 80.0 ms | 83.1 ms |
| Signing | 58.7 ms | 64.1 ms | 115.5 ms | 106.9 ms |
| Verification | 131.7 ms | 227.8 ms | 228.7 ms | 375.4 ms |

It uses about 25 KB of stack for signing and verification, against about 3 KB of stack and
12 KB of heap for mbedTLS. On the ESP32-S3 a 48 KiB task stack no longer fitted in
internal RAM once the code was there at -O3; 32 KiB was enough.

## On the ESP32-S3, placement decides wolfSSL's and libsecp256k1's signing speed

| ESP32-S3 op | Code and tables in flash | Same, 64 KB data cache | Code and tables in internal RAM |
|---|---|---|---|
| P-521 signing (wolfSSL) | 280.5 ms | 116.6 ms | 115.5 ms |
| P-521 signing (mbedTLS) | 107.3 ms | 107.0 ms | 106.9 ms |
| ECDSA signing (libsecp256k1) | 9.03 ms | 7.82 ms | 6.15 ms |

wolfSSL's base-point table is 42 KiB, so the larger data cache alone recovers nearly all
of the loss. mbedTLS does not respond to either change. Rule: before ruling a library out
on the ESP32-S3, time it with its tables in internal RAM or with the 64 KB data cache.

-O3 is not a safe default for wolfSSL there: verification improved (239.6 to 228.7 ms),
but signing went from 115.5 to 134.4 ms. The cause was not found. On the ESP32-P4, -O3 was
slightly faster for all three operations.
