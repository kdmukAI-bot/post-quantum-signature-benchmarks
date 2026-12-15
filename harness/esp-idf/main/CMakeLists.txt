# ESP-IDF build of the shared benchmark (harness/common) over Blockstream's Jade scheme
# sources. The scheme sources are copied from third_party/jade-hbs at configure time
# (unmodified apart from renaming slhdsa-c's sha2_256_compress so a replacement can stand
# in for it).
#
# Cache variables (pass with idf.py -D...):
#   PQB_SHRINCS=B|L             SHRINCS variant (default B)
#   PQB_SLH_COMPRESS=soft|hw    SLH-DSA SHA-256 compression: plain C or the SHA peripheral
#   PQB_JADE_SHA_SEMANTICS=1    leave Jade's unstarted mbedTLS contexts as they are (to
#                               reproduce the Jade firmware's SHRINCS output exactly)
#   PQB_RUNS=N                  runs per timed operation (default 10)
#   PQB_DUAL_CORE=1             enable Blockstream's dual-core paths in slh_dsa.c and
#                               wots_c.c (their "Comment to make it multithread" defines)
#   PQB_SHA_API=mbedtls|direct  how SHRINCS and XMSS hash: ESP-IDF's mbedTLS (default), or
#                               a direct SHA-256 API over slhdsa-c's code and the selected
#                               compression function (no mbedTLS locking per call)
#
# Optimization options (added later; all default off, and the builds above are unchanged):
#   PQB_SLH_COMPRESS=hwreg     the SHA peripheral through its registers, mode set once per
#                              hold, compression function in IRAM
#                              (sha256_compress_hwreg.c)
#   PQB_SLH_COMPRESS=hwshadow  as hwreg, writing only the message-register words that
#                              changed since the previous block
#                              (sha256_compress_hwshadow.c)
#   PQB_SLH_COMPRESS=hwmin     as hwshadow, and no state-register writes for blocks that
#                              start from the initial value or continue the previous block
#                              (sha256_compress_hwmin.c)
#   PQB_SLH_COMPRESS=hwshare   as hwshadow, and the second core uses the SHA peripheral
#                              while the first core is not hashing
#                              (sha256_compress_hwshare.c; dual-core builds)
#   PQB_SLH_COMPRESS=hwshareslh  as hwshare for SLH-DSA operations, as hwshadow for
#                              SHRINCS and XMSS (sha256_compress_hwshareslh.c)
#   PQB_SLH_COMPRESS=mb        run-time selectable, counting backend for the
#                              microbenchmark
#   PQB_DIRECT_FAST=1          with PQB_SHA_API=direct: the context API with fewer copies
#                              (sha256_ctx_fast.c instead of sha256_ctx_direct.c)
#   PQB_MICROBENCH=1           run the SHA-256 compression microbenchmark instead of the
#                              benchmark jobs (needs PQB_SLH_COMPRESS=mb and
#                              PQB_SHA_API=direct)
#   PQB_IRAM=1                 place the scheme code and the SHA-256 code in IRAM
#                              (linker fragment pqb_iram.lf; no source changes)
#   PQB_COPTS="-O3;..."        extra compile options for this component, after the
#                              defaults
#   PQB_SCREEN=1               signing operations only, without the self-tests (screening)
#   PQB_TAG=text               appended to the variant string, to label optimized builds
#
# Round 2 (all builds): the lattice schemes (mldsa-native and c-fn-dsa from third_party/,
# unmodified; see harness/common/op_mldsa.c and op_fndsa.c) and the verification vectors
# harness/linux/vectors/vectors-<PQB_SHRINCS>.bin (made by the host harness, pq_bench
# --write-vectors) are compiled in, and the job set is chosen at run time over the console
# (bench_esp.c). Lattice code stays in flash in every build (PQB_IRAM places only
# the hash-based scheme code, as before).
# sdkconfig overlays (cache sizes and similar) are selected with the standard
# SDKCONFIG_DEFAULTS variable, for example
# -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.opt-cache".
#
# Round 5, elliptic-curve signatures (all off by default; the builds above are unchanged):
#   PQB_ECC=1              add the ops of harness/common/op_ecc.c (job set "ecc"): ECDSA
#                          over P-521 and secp256k1 with ESP-IDF's mbedTLS, and ECDSA and
#                          BIP340 Schnorr over secp256k1 with libsecp256k1
#                          (third_party/secp256k1, unmodified; schnorrsig and extrakeys
#                          modules). Needs the larger app partition of sdkconfig.ecc.
#   PQB_SECP_WINDOW=N      libsecp256k1's ECMULT_WINDOW_SIZE, the verification tables
#                          (default 15, the library's default: 1 MiB of flash)
#   PQB_SECP_COMB=B,T      libsecp256k1's COMB_BLOCKS and COMB_TEETH, the signing table
#                          (default 11,6, the library's default: 22 KiB)
#   PQB_ECC_IRAM=1|2       1: libsecp256k1's code and signing table, and mbedTLS's
#                          big-number and elliptic-curve code, in internal RAM
#                          (pqb_ecc_iram.lf; with PQB_ECC_WOLF, wolfSSL's code too,
#                          pqb_ecc_iram_wolf.lf); 2: libsecp256k1's verification tables
#                          too (pqb_ecc_iram_verify.lf; needs a small PQB_SECP_WINDOW)
#   PQB_P521V_IRAM=1       round 8: this harness's own P-521 verification (op
#                          own_p521_verify, harness/common/ecc/p521_verify.c) and its
#                          table in internal RAM (pqb_p521v_iram.lf), with or without
#                          PQB_ECC_IRAM
#   PQB_P521V_RSA=1        round 8, ESP32-S3 and ESP32-P4: that verification's products
#                          in pairs, one of each on the RSA unit while the processor
#                          computes the other (p521v_rsa_esp.c; not with PQB_P521_HWMUL)
#   PQB_ECC_WOLF=c32       also add wolfSSL v5.9.4's ECDSA over P-521 (ops wolfssl_p521_*;
#                          third_party/wolfssl, configured by
#                          harness/common/ecc/pqb_wolfssl_settings.h) with its
#                          single-precision code for the curve in portable C with
#                          32-bit words, the only flavor for the ESP32 boards' Xtensa
#                          and RISC-V cores
#   PQB_ECC_WOLF_SMALL=1   wolfSSL's smaller and slower SP code (WOLFSSL_SP_SMALL)
#   PQB_ECC_WOLF_SMALL_STACK=1  SP's large local tables on the heap instead of the stack
#                          (WOLFSSL_SP_SMALL_STACK)
#   PQB_ECC_WINDOW=N       mbedTLS's MBEDTLS_ECP_WINDOW_SIZE (default 4; set for the whole
#                          build in harness/esp-idf/CMakeLists.txt)
# The other mbedTLS settings (hardware big-number unit, fixed-point tables, and so on)
# are sdkconfig options; sdkconfig.ecc-l1 turns the chip's cryptography hardware off.
#
# Round 6, the SHRINCS draft (off by default; the builds above are unchanged):
#   PQB_SBIP=1             add the ops of harness/common/op_shrincs_bip.c (job sets
#                          "sbip", "sbiptree", and "sbipsl"). With PQB_IRAM, the stateful
#                          path's code goes to IRAM too (pqb_iram_sbip.lf).
#
# Speed exploration for SPHINCS+ 2^40 signing (the SHRINCS draft's stateless path) on the
# ESP32-S3 (all off by default; the builds above are unchanged):
#   PQB_SPX_SET=1          add the job sets "spx" (SPHINCS+ 2^40 signing) and "spxk" (its
#                          key generation, signing, and verification), and with PQB_ECC
#                          "p521x" (P-521 signing and verification alone)
#   PQB_TOP_LEAVES=1       the SLH-DSA sign ops pass slh_sign() the top layer's leaves,
#                          kept from key generation (harness/common/op_slh.c)
#   PQB_SLH_COMPRESS=hwchain  as hwshadow, and the WOTS+ chains of the SLH-DSA ops drive
#                          the SHA unit directly (sha256_compress_hwchain.c, through the
#                          PQB_SLH_HOOK of harness/common/op_slh.c)
#   PQB_HWCHAIN=N          with hwchain: 1 (default) the WOTS+ chains only; 2 also the
#                          FORS values and leaves, F, H, and T_l; 3 also two whole chains
#                          in turn, each one's block written while the other's hashes; 4
#                          also FORS leaves in pairs the same way, and blocks built as
#                          words
#   PQB_HWC_VREAD=1        with hwchain level 3 or more: read each result with one 128-bit
#                          vector load (hwc_next())
#   PQB_HWC_HSPLIT=1       with hwchain level 3 or more: write half the state words before
#                          reading the result (a slower timing variant)
#   PQB_HWC_DUAL=N         with hwchain level 3 or more: a task on the second core
#                          computes the last N chains of each WOTS+ public key in plain C
#                          while the first core computes the others with the SHA unit
#   PQB_HWC_DUAL_FORS=M    with PQB_HWC_DUAL: the second core also computes the last M
#                          leaves (a multiple of 8) of each FORS tree's largest subtree
#   PQB_SBIP_SL_SPEED=1    with PQB_SBIP: the draft's own ops get op_slh.c's speed options
#                          too (the hwchain hook for their stateless path, so for key
#                          generation's stateless part; PQB_TOP_LEAVES for sbip_sign_sl),
#                          as on the RP2350 (harness/common/op_shrincs_bip.c)
#   PQB_SSF_FAST=1         with hwchain level 3 or more and PQB_SBIP: the stateful path's
#                          unbalanced-tree leaves run their chains in pairs on the SHA
#                          unit, and with PQB_HWC_DUAL the second core takes whole leaves
#                          from the end in plain C (sha256_compress_hwchain.c,
#                          hwc_ssf_leaves()). Adds the job set "sbipu" (SPHINCS+ 2^40
#                          key generation, and u255's key generation, tree, and signing).
#   PQB_SLH_COMPRESS=p4    ESP32-P4 only: the ESP32-P4's optimized code, from the prototype
#                          application (sha256_compress_p4.c, and p4/ in place of
#                          third_party's slh_dsa.c, slh_sha2.c, sha2_256.c, slh_var.h, and
#                          sha2_api.h): the SHA unit through its registers, held by the
#                          caller's core for each operation, and with PQB_P4_CORES=2 the
#                          PIE on the other core. With PQB_SSF_FAST and PQB_SBIP, the
#                          stateful tree's leaves the same way (p4_ssf_leaves()).
#   PQB_P4_CORES=N         with p4: 2 (default) or 1
#   PQB_HWC_FB=B           with hwchain level 4: FORS leaves in batches of B (4 or 8)
#                          instead of pairs
#   PQB_HWC_TP=1           with hwchain level 3 or more: T_l writes each block while the
#                          previous one hashes
#   PQB_X_PROBE=1          add the job set "xprobe": the SHA unit access probe of
#                          x_s3_probe.c (vector loads and stores, writes while hashing)
#   PQB_P521_INV=1         with PQB_ECC: mbedTLS's modular inversions for moduli of up to
#                          521 bits use constant-time safegcd (x_s3_p521.c, linked with
#                          --wrap=mbedtls_mpi_gcd_modinv_odd)
#   PQB_P521_MUL=1         with PQB_ECC: mbedTLS's multiplications of numbers of up to 17
#                          limbs need no heap copy, and squares compute each cross product
#                          once (x_s3_p521.c, linked with --wrap=mbedtls_mpi_mul_mpi)
#   PQB_P521_HWMUL=1       with PQB_P521_MUL: those multiplications run on the RSA
#                          accelerator, driven directly and kept on, on the core that runs
#                          the benchmark task (the other core multiplies in software)
#                          (PQB_COPTS=-DPQB_P521_HWWORDS=15: the unit multiplies the low
#                          15 limbs, the processor the rest meanwhile; -DPQB_P521_HWNOZ=1:
#                          no zeros written below Y, which the TRM does not cover;
#                          -DPQB_P521_HWSHARE=1: either core uses the unit when it is
#                          free, and multiplies in software otherwise)
#   PQB_P521_CSEL=1        with PQB_ECC: mbedTLS's constant-time conditional assignment
#                          does less work per limb (x_s3_p521.c, linked with
#                          --wrap=mbedtls_mpi_safe_cond_assign)
#   PQB_P521_MODP=1        with one of the other PQB_P521_ options: P-521 groups reduce
#                          mod p in one pass (x_s3_p521.c, linked with
#                          --wrap=mbedtls_ecp_group_load)
#   PQB_P521_PROF=1        diagnostics, with PQB_P521_MUL, PQB_P521_CSEL, and
#                          PQB_P521_MODP: time one k*G and print the cycles of each
#                          big-number function that ecp.c calls (pass-through --wrap of
#                          each)
#   PQB_P521_DUAL=1        with PQB_ECC: ECDSA signing over P-521 computes its nonce point
#                          on both cores, the scalar split in two (x_s3_p521.c, linked
#                          with --wrap=mbedtls_ecp_mul_restartable;
#                          PQB_COPTS=-DPQB_P521_SPLIT=H moves the split from bit 264)

set(PQB_ROOT ${CMAKE_CURRENT_LIST_DIR}/../../..)
set(JADE_MAIN ${PQB_ROOT}/third_party/jade-hbs/main)
set(MLDSA_DIR ${PQB_ROOT}/third_party/mldsa-native/mldsa)
set(FNDSA_DIR ${PQB_ROOT}/third_party/c-fn-dsa)
set(GEN ${CMAKE_BINARY_DIR}/pqgen)

if(NOT DEFINED PQB_SHRINCS)
    set(PQB_SHRINCS B)
endif()
if(NOT DEFINED PQB_SLH_COMPRESS)
    set(PQB_SLH_COMPRESS soft)
endif()
if(NOT DEFINED PQB_RUNS)
    set(PQB_RUNS 10)
endif()
if(NOT DEFINED PQB_SHA_API)
    set(PQB_SHA_API mbedtls)
endif()
set(PQB_EXTRA_SRCS "")
set(PQB_SHIM_DIRS shim)
if(PQB_SHA_API STREQUAL "direct")
    set(PQB_EXTRA_SRCS sha256_ctx_direct.c)
    set(PQB_SHIM_DIRS shim_direct shim)
    if(PQB_DIRECT_FAST)
        set(PQB_EXTRA_SRCS sha256_ctx_fast.c)
    endif()
endif()
if(PQB_MICROBENCH)
    if(NOT PQB_SLH_COMPRESS STREQUAL "mb" OR NOT PQB_SHA_API STREQUAL "direct")
        message(FATAL_ERROR
                "PQB_MICROBENCH needs PQB_SLH_COMPRESS=mb and PQB_SHA_API=direct")
    endif()
    list(APPEND PQB_EXTRA_SRCS microbench_esp.c)
endif()
set(PQB_LDFRAGMENTS "")
if(PQB_IRAM)
    set(PQB_LDFRAGMENTS pqb_iram.lf)
endif()
if(PQB_ECC AND PQB_P521V_IRAM)
    list(APPEND PQB_LDFRAGMENTS pqb_p521v_iram.lf)
endif()
if(PQB_ECC AND PQB_ECC_IRAM)
    list(APPEND PQB_LDFRAGMENTS pqb_ecc_iram.lf)
    if(PQB_ECC_IRAM EQUAL 2)
        list(APPEND PQB_LDFRAGMENTS pqb_ecc_iram_verify.lf)
    endif()
endif()
if(PQB_P521V_RSA)
    if(NOT PQB_ECC OR NOT IDF_TARGET MATCHES "^esp32(s3|p4)$")
        message(FATAL_ERROR "PQB_P521V_RSA needs PQB_ECC and the ESP32-S3 or ESP32-P4")
    endif()
    list(APPEND PQB_EXTRA_SRCS p521v_rsa_esp.c)
endif()
if(PQB_X_PROBE)
    list(APPEND PQB_EXTRA_SRCS x_s3_probe.c)
endif()
if(PQB_P521_MODP AND NOT (PQB_P521_DUAL OR PQB_P521_INV OR PQB_P521_MUL OR PQB_P521_CSEL))
    # op_ecc.c runs the self-checks only when one of the others is set
    message(FATAL_ERROR "PQB_P521_MODP needs one of the other PQB_P521_ options")
endif()
if(PQB_P521_DUAL OR PQB_P521_INV OR PQB_P521_MUL OR PQB_P521_CSEL)
    if(NOT PQB_ECC)
        message(FATAL_ERROR "the PQB_P521_ options need PQB_ECC")
    endif()
    list(APPEND PQB_EXTRA_SRCS x_s3_p521.c)
endif()
if(PQB_SBIP)
    list(APPEND PQB_EXTRA_SRCS ${PQB_ROOT}/harness/common/op_shrincs_bip.c
         ${PQB_ROOT}/harness/common/shrincs_bip/shrincs_sf.c)
    if(PQB_IRAM)
        list(APPEND PQB_LDFRAGMENTS pqb_iram_sbip.lf)
    endif()
endif()
set(PQB_EXTRA_INCS "")
set(P4_DIR ${CMAKE_CURRENT_LIST_DIR}/p4)
if(PQB_SLH_COMPRESS STREQUAL "p4")
    if(NOT IDF_TARGET STREQUAL "esp32p4")
        message(FATAL_ERROR "PQB_SLH_COMPRESS=p4 is for the ESP32-P4")
    endif()
    if(PQB_DUAL_CORE)
        message(FATAL_ERROR "PQB_SLH_COMPRESS=p4 has two-core code of its own: PQB_P4_CORES")
    endif()
    if(NOT DEFINED PQB_P4_CORES)
        set(PQB_P4_CORES 2)
    endif()
    if(NOT PQB_P4_CORES EQUAL 1 AND NOT PQB_P4_CORES EQUAL 2)
        message(FATAL_ERROR "PQB_P4_CORES is ${PQB_P4_CORES}; it must be 1 or 2")
    endif()
    list(APPEND PQB_EXTRA_SRCS ${P4_DIR}/esp32/sha256_hardware.c ${P4_DIR}/esp32/sha256_pie.c
         ${P4_DIR}/esp32/sha256_pie.S)
    list(APPEND PQB_EXTRA_INCS ${P4_DIR})
    if(PQB_IRAM)
        list(APPEND PQB_LDFRAGMENTS pqb_iram_p4.lf)
    endif()
endif()
if(PQB_ECC)
    set(SECP_DIR ${PQB_ROOT}/third_party/secp256k1)
    if(NOT EXISTS ${SECP_DIR}/src/secp256k1.c)
        message(FATAL_ERROR "missing ${SECP_DIR}: check out third_party/secp256k1")
    endif()
    if(NOT DEFINED PQB_SECP_WINDOW)
        set(PQB_SECP_WINDOW 15)
    endif()
    if(NOT DEFINED PQB_SECP_COMB)
        set(PQB_SECP_COMB "11,6")
    endif()
    string(REPLACE "," ";" PQB_SECP_COMB_LIST "${PQB_SECP_COMB}")
    list(GET PQB_SECP_COMB_LIST 0 PQB_SECP_COMB_BLOCKS)
    list(GET PQB_SECP_COMB_LIST 1 PQB_SECP_COMB_TEETH)
    file(STRINGS ${SECP_DIR}/CMakeLists.txt SECP_VERSION_LINE REGEX "^  VERSION [0-9.]+$")
    string(REGEX REPLACE "^  VERSION " "" PQB_SECP_VERSION "${SECP_VERSION_LINE}")
    set(SECP_SRCS ${SECP_DIR}/src/secp256k1.c ${SECP_DIR}/src/precomputed_ecmult.c
        ${SECP_DIR}/src/precomputed_ecmult_gen.c)
    set(SECP_DEFS ENABLE_MODULE_EXTRAKEYS=1 ENABLE_MODULE_SCHNORRSIG=1
        ECMULT_WINDOW_SIZE=${PQB_SECP_WINDOW} COMB_BLOCKS=${PQB_SECP_COMB_BLOCKS}
        COMB_TEETH=${PQB_SECP_COMB_TEETH})
    list(APPEND PQB_EXTRA_SRCS ${PQB_ROOT}/harness/common/op_ecc.c
        ${PQB_ROOT}/harness/common/ecc/p521_verify.c
        ${PQB_ROOT}/harness/common/ecc/p521v_dual.c ${SECP_SRCS})
    list(APPEND PQB_EXTRA_INCS ${SECP_DIR}/include)
    set(OPECC_DEFS PQB_SECP_WINDOW=${PQB_SECP_WINDOW}
        PQB_SECP_COMB_BLOCKS=${PQB_SECP_COMB_BLOCKS}
        PQB_SECP_COMB_TEETH=${PQB_SECP_COMB_TEETH}
        "PQB_SECP_VERSION=\"${PQB_SECP_VERSION}\"")
    set(WOLF_SRCS "")
    if(DEFINED PQB_ECC_WOLF AND NOT PQB_ECC_WOLF STREQUAL "")
        if(NOT PQB_ECC_WOLF STREQUAL "c32")
            message(FATAL_ERROR "PQB_ECC_WOLF=${PQB_ECC_WOLF}: the ESP32 builds take c32 only")
        endif()
        set(WOLF_DIR ${PQB_ROOT}/third_party/wolfssl)
        if(NOT EXISTS ${WOLF_DIR}/wolfcrypt/src/sp_c32.c)
            message(FATAL_ERROR "missing ${WOLF_DIR}: check out wolfSSL v5.9.4")
        endif()
        set(WOLF_SRCS ecc.c sp_int.c sp_${PQB_ECC_WOLF}.c wolfmath.c hmac.c sha512.c
            random.c)
        list(TRANSFORM WOLF_SRCS PREPEND ${WOLF_DIR}/wolfcrypt/src/)
        set(WOLF_DEFS WOLFSSL_USER_SETTINGS PQB_WOLF_SP=${PQB_ECC_WOLF})
        if(PQB_ECC_WOLF_SMALL)
            list(APPEND WOLF_DEFS PQB_WOLF_SMALL)
        endif()
        if(PQB_ECC_WOLF_SMALL_STACK)
            list(APPEND WOLF_DEFS PQB_WOLF_SMALL_STACK)
        endif()
        set(WOLF_INCS ${PQB_ROOT}/harness/common/ecc/wolfssl_user ${WOLF_DIR})
        list(APPEND OPECC_DEFS PQB_ECC_WOLFSSL ${WOLF_DEFS})
        list(APPEND PQB_EXTRA_SRCS ${WOLF_SRCS})
        if(PQB_ECC_IRAM)
            list(APPEND PQB_LDFRAGMENTS pqb_ecc_iram_wolf.lf)
        endif()
    elseif(PQB_ECC_WOLF_SMALL OR PQB_ECC_WOLF_SMALL_STACK)
        message(FATAL_ERROR "PQB_ECC_WOLF_SMALL and PQB_ECC_WOLF_SMALL_STACK need PQB_ECC_WOLF")
    endif()
endif()

if(NOT CMAKE_BUILD_EARLY_EXPANSION)
    file(REMOVE_RECURSE ${GEN})
    file(COPY ${JADE_MAIN}/shrincs ${JADE_MAIN}/slh_dsa ${JADE_MAIN}/xmss DESTINATION ${GEN})
    if(PQB_SLH_COMPRESS STREQUAL "p4")
        file(COPY ${P4_DIR}/slh_dsa/slh_dsa.c ${P4_DIR}/slh_dsa/slh_sha2.c
             ${P4_DIR}/slh_dsa/sha2_256.c ${P4_DIR}/slh_dsa/slh_var.h
             ${P4_DIR}/slh_dsa/sha2_api.h DESTINATION ${GEN}/slh_dsa)
    endif()
    file(READ ${GEN}/slh_dsa/sha2_256.c SHA_SRC)
    string(REPLACE "void sha2_256_compress(void *v)\n" "void sha2_256_compress_soft(void *v)\n"
           SHA_SRC_RENAMED "${SHA_SRC}")
    if(SHA_SRC_RENAMED STREQUAL SHA_SRC)
        message(FATAL_ERROR "could not rename sha2_256_compress in slh_dsa/sha2_256.c")
    endif()
    file(WRITE ${GEN}/slh_dsa/sha2_256.c "${SHA_SRC_RENAMED}")
    if(PQB_DUAL_CORE)
        foreach(f slh_dsa/slh_dsa.c shrincs/wots_c.c)
            file(READ ${GEN}/${f} SRC)
            string(REPLACE "#define CONFIG_FREERTOS_UNICORE 1\n"
                   "/* dual-core build: single-core define removed */\n" SRC_DUAL "${SRC}")
            if(SRC_DUAL STREQUAL SRC)
                message(FATAL_ERROR "could not remove the single-core define in ${f}")
            endif()
            file(WRITE ${GEN}/${f} "${SRC_DUAL}")
        endforeach()
    endif()
    file(WRITE ${GEN}/jade_tasks.h
         "#pragma once\n#define JADE_CORE_PRIMARY 0\n#define JADE_CORE_SECONDARY 1\n"
         "#define JADE_TASK_PRIO_TEMPORARY 5\n")
endif()

set(SCHEME_SRCS
    shrincs/address.c shrincs/hash.c shrincs/pors_fp.c shrincs/shrincs.c shrincs/uxmss.c
    shrincs/wots_c.c shrincs/xmss.c
    slh_dsa/sha2_256.c slh_dsa/sha2_512.c slh_dsa/sha3_api.c slh_dsa/sha3_f1600.c
    slh_dsa/slh_dsa.c slh_dsa/slh_prehash.c slh_dsa/slh_sha2.c slh_dsa/slh_shake.c
    xmss/fips202.c xmss/hash_address.c xmss/hash.c xmss/params.c xmss/randombytes.c
    xmss/utils.c xmss/wots.c xmss/xmss_commons.c xmss/xmss_core.c xmss/xmss.c)
list(TRANSFORM SCHEME_SRCS PREPEND ${GEN}/)

set(PQB_VECTORS_FILE ${PQB_ROOT}/harness/linux/vectors/vectors-${PQB_SHRINCS}.bin)
if(NOT EXISTS ${PQB_VECTORS_FILE})
    message(FATAL_ERROR "missing ${PQB_VECTORS_FILE}: run the host harness with --write-vectors")
endif()
set(MLDSA_SRCS ${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all.c
    ${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all_lowram.c)
set(FNDSA_SRCS codec.c mq.c sha3.c sysrng.c util.c kgen.c kgen_fxp.c kgen_gauss.c kgen_mp31.c
    kgen_ntru.c kgen_poly.c kgen_zint31.c sign.c sign_core.c sign_fpoly.c sign_fpr.c
    sign_sampler.c vrfy.c)
list(TRANSFORM FNDSA_SRCS PREPEND ${FNDSA_DIR}/)

idf_component_register(
    SRCS bench_esp.c sha256_compress_${PQB_SLH_COMPRESS}.c ${PQB_EXTRA_SRCS}
         ${PQB_ROOT}/harness/common/common.c ${PQB_ROOT}/harness/common/op_slh.c
         ${PQB_ROOT}/harness/common/op_shrincs.c ${PQB_ROOT}/harness/common/op_xmss.c
         ${PQB_ROOT}/harness/common/op_mldsa.c ${PQB_ROOT}/harness/common/op_fndsa.c
         ${PQB_ROOT}/harness/common/vectors.c ${PQB_ROOT}/harness/common/vectors_blob.c
         ${SCHEME_SRCS} ${MLDSA_SRCS} ${FNDSA_SRCS}
    PRIV_INCLUDE_DIRS ${PQB_SHIM_DIRS} ${GEN} ${PQB_ROOT}/harness/common ${FNDSA_DIR}
                      ${PQB_EXTRA_INCS}
    PRIV_REQUIRES mbedtls esp_timer esp_hw_support esp_driver_usb_serial_jtag esp_driver_uart
    LDFRAGMENTS ${PQB_LDFRAGMENTS})

set_source_files_properties(${PQB_ROOT}/harness/common/vectors_blob.c PROPERTIES
    COMPILE_DEFINITIONS "PQB_VECTORS_FILE=\"${PQB_VECTORS_FILE}\""
    OBJECT_DEPENDS ${PQB_VECTORS_FILE})
set_source_files_properties(${PQB_ROOT}/harness/common/vectors.c PROPERTIES
    COMPILE_DEFINITIONS PQB_HAVE_VECTORS=1
    OBJECT_DEPENDS ${PQB_VECTORS_FILE})
set_source_files_properties(${MLDSA_SRCS} PROPERTIES
    COMPILE_DEFINITIONS "MLD_CONFIG_FILE=\"pqb_mldsa_config.h\""
    INCLUDE_DIRECTORIES "${PQB_ROOT}/harness/common/lattice;${MLDSA_DIR}"
    OBJECT_DEPENDS "${PQB_ROOT}/harness/common/lattice/pqb_mldsa_config.h;${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all.c")
set_source_files_properties(${FNDSA_SRCS} PROPERTIES
    COMPILE_DEFINITIONS "FNDSA_AVX2=0;FNDSA_SSE2=0;FNDSA_NEON=0;FNDSA_RV64D=0"
    COMPILE_OPTIONS "-w")

if(PQB_SLH_COMPRESS STREQUAL "p4")
    set(PQB_CORES p4-cores-${PQB_P4_CORES})
elseif(PQB_DUAL_CORE)
    set(PQB_CORES dual-core)
else()
    set(PQB_CORES single-core)
endif()
set(PQB_VARIANT_STR
    "shrincs-${PQB_SHRINCS} compress-${PQB_SLH_COMPRESS} sha-api-${PQB_SHA_API} ${PQB_CORES}")
if(DEFINED PQB_TAG AND NOT PQB_TAG STREQUAL "")
    string(APPEND PQB_VARIANT_STR " ${PQB_TAG}")
endif()
target_compile_definitions(${COMPONENT_LIB} PRIVATE
    SHRINCS_${PQB_SHRINCS} PQB_RUNS=${PQB_RUNS}
    PQB_VARIANT="${PQB_VARIANT_STR}")
if(PQB_MICROBENCH)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_MICROBENCH=1)
endif()
if(PQB_SCREEN)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SCREEN=1)
endif()
if(PQB_SBIP)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SBIP=1)
endif()
if(PQB_SPX_SET)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SPX_SET=1)
endif()
if(PQB_TOP_LEAVES)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_TOP_LEAVES=1)
endif()
if(PQB_SBIP_SL_SPEED)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SBIP_SL_SPEED=1)
endif()
if(PQB_SLH_COMPRESS STREQUAL "p4")
    # As the prototype's native/CMakeLists.txt: the SHA unit for the caller's core, and with
    # two cores the PIE on the other; the bit-manipulation extension, which the ESP32-P4's
    # cores have but ESP-IDF's -march leaves out, for the plain-C and PIE-side hashing;
    # sha256_hardware.c's compression renamed, for sha256_compress_p4.c to wrap
    target_compile_definitions(${COMPONENT_LIB} PRIVATE P2MR_HARDWARE_SHA256=1)
    if(PQB_P4_CORES EQUAL 2)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE P2MR_DUAL_CORE=1 P2MR_PIE=1)
    endif()
    set_source_files_properties(${GEN}/slh_dsa/sha2_256.c ${P4_DIR}/esp32/sha256_pie.c
        PROPERTIES COMPILE_OPTIONS
        "-march=rv32imafc_zicsr_zifencei_zba_zbb_zbs_xesploop_xespv")
    set_source_files_properties(${P4_DIR}/esp32/sha256_hardware.c PROPERTIES
        COMPILE_DEFINITIONS sha2_256_compress=p4_unit_compress)
    if(PQB_SSF_FAST)
        if(NOT PQB_SBIP)
            message(FATAL_ERROR "PQB_SSF_FAST needs PQB_SBIP=1")
        endif()
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SSF_LEAVES=p4_ssf_leaves)
    endif()
elseif(PQB_SLH_COMPRESS STREQUAL "hwchain")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SLH_HOOK=1)
    if(DEFINED PQB_HWCHAIN AND NOT PQB_HWCHAIN STREQUAL "")
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_HWCHAIN=${PQB_HWCHAIN})
    endif()
    foreach(opt PQB_HWC_HSPLIT PQB_HWC_VREAD PQB_HWC_TP)
        if(${opt})
            target_compile_definitions(${COMPONENT_LIB} PRIVATE ${opt}=1)
        endif()
    endforeach()
    if(PQB_HWC_DUAL)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_HWC_DUAL=${PQB_HWC_DUAL})
    endif()
    if(PQB_HWC_DUAL_FORS)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE
            PQB_HWC_DUAL_FORS=${PQB_HWC_DUAL_FORS})
    endif()
    if(PQB_HWC_FB)
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_HWC_FB=${PQB_HWC_FB})
    endif()
    if(PQB_SSF_FAST)
        if(NOT PQB_SBIP)
            message(FATAL_ERROR "PQB_SSF_FAST needs PQB_SBIP=1")
        endif()
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SSF_LEAVES=hwc_ssf_leaves)
    endif()
elseif(PQB_SSF_FAST)
    message(FATAL_ERROR
            "PQB_SSF_FAST needs PQB_SLH_COMPRESS=hwchain (ESP32-S3) or p4 (ESP32-P4)")
endif()
if(PQB_X_PROBE)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_X_PROBE=1)
endif()
if(PQB_P521_DUAL)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_DUAL=1)
    target_link_libraries(${COMPONENT_LIB} INTERFACE
        "-Wl,--wrap=mbedtls_ecp_mul_restartable")
endif()
if(PQB_P521_INV)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_INV=1)
    target_link_libraries(${COMPONENT_LIB} INTERFACE
        "-Wl,--wrap=mbedtls_mpi_gcd_modinv_odd")
endif()
if(PQB_P521_MUL)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_MUL=1)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=mbedtls_mpi_mul_mpi")
endif()
if(PQB_P521_PROF)
    # diagnostics only (x_s3_p521.c): pass-through wraps that time ecp.c's big-number
    # calls
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_PROF=1)
    foreach(f mbedtls_mpi_copy mbedtls_mpi_cmp_int mbedtls_mpi_cmp_mpi mbedtls_mpi_lset
            mbedtls_mpi_sub_mpi mbedtls_mpi_sub_abs mbedtls_mpi_add_mpi mbedtls_mpi_shift_l
            mbedtls_mpi_get_bit mbedtls_mpi_mul_int mbedtls_mpi_free mbedtls_mpi_init)
        target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=${f}")
    endforeach()
endif()
if(PQB_P521_MODP)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_MODP=1)
    target_link_libraries(${COMPONENT_LIB} INTERFACE "-Wl,--wrap=mbedtls_ecp_group_load")
endif()
if(PQB_P521V_RSA)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE P521V_HW_MUL=1)
endif()
if(PQB_P521_HWMUL)
    if(NOT PQB_P521_MUL)
        message(FATAL_ERROR "PQB_P521_HWMUL needs PQB_P521_MUL")
    endif()
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_HWMUL=1)
endif()
if(PQB_P521_CSEL)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_P521_CSEL=1)
    target_link_libraries(${COMPONENT_LIB} INTERFACE
        "-Wl,--wrap=mbedtls_mpi_safe_cond_assign")
endif()
if(PQB_ECC)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_ECC=1)
    set_source_files_properties(${SECP_SRCS} PROPERTIES COMPILE_DEFINITIONS "${SECP_DEFS}")
    set_source_files_properties(${PQB_ROOT}/harness/common/op_ecc.c PROPERTIES
        COMPILE_DEFINITIONS "${OPECC_DEFS}")
    if(WOLF_SRCS)
        # bench_esp.c lists the wolfSSL jobs; op_ecc.c and wolfSSL read the settings
        target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_ECC_WOLFSSL=1)
        set_source_files_properties(${PQB_ROOT}/harness/common/op_ecc.c PROPERTIES
            INCLUDE_DIRECTORIES "${WOLF_INCS}")
        set_source_files_properties(${WOLF_SRCS} PROPERTIES
            COMPILE_DEFINITIONS "${WOLF_DEFS}" INCLUDE_DIRECTORIES "${WOLF_INCS}"
            OBJECT_DEPENDS "${PQB_ROOT}/harness/common/ecc/pqb_wolfssl_settings.h")
    endif()
endif()
if(PQB_SHA_API STREQUAL "direct")
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_SHA_API_DIRECT=1)
endif()
# wots_c.c includes freertos/task.h first; Jade's single-file build had FreeRTOS.h earlier.
# C only: the ESP32-P4's PIE code (p4/esp32/sha256_pie.S) is assembly.
target_compile_options(${COMPONENT_LIB} PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:SHELL:-include freertos/FreeRTOS.h>")
if(PQB_JADE_SHA_SEMANTICS)
    target_compile_definitions(${COMPONENT_LIB} PRIVATE PQB_JADE_SHA_SEMANTICS=1)
endif()
target_compile_options(${COMPONENT_LIB} PRIVATE
    -Wno-unused-function -Wno-unused-variable -Wno-unused-but-set-variable
    -Wno-maybe-uninitialized -Wno-format)
if(DEFINED PQB_COPTS AND NOT PQB_COPTS STREQUAL "")
    target_compile_options(${COMPONENT_LIB} PRIVATE ${PQB_COPTS})
endif()
