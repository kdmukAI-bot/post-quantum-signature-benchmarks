# Pico SDK build of the shared benchmark (harness/common) for the Waveshare RP2350 Touch
# LCD 2 (RP2350A, Arm Cortex-M33 cores only; the Hazard3 RISC-V cores are not used). Built
# in the pinned Docker image of harness/pico/docker/Dockerfile by
# scripts/r4_rp2350_build.sh.
#
# Blockstream's Jade scheme sources are copied from third_party/jade-hbs at configure
# time, unmodified apart from the two edits both other harnesses make: slhdsa-c's
# sha2_256_compress() is renamed so a replacement can stand in for it, and in two-core
# builds the "#define CONFIG_FREERTOS_UNICORE 1" line of slh_dsa.c and wots_c.c is removed
# (Jade's "Comment to make it multithread" switch). The lattice libraries are compiled
# from third_party/, unmodified.
#
# The application runs under FreeRTOS SMP (raspberrypi/FreeRTOS-Kernel, RP2350_ARM_NTZ
# port), as Jade and the ESP32 harness run under ESP-IDF's FreeRTOS, so Jade's two-core
# code paths (xTaskCreatePinnedToCore, task notifications, vTaskDelay, vTaskDelete) run
# with their own semantics; shim/freertos/task.h maps the ESP-IDF names onto the kernel.
#
# Cache variables (pass with cmake -D...):
#   PQB_SHRINCS=B|L          SHRINCS variant (default B)
#   PQB_SLH_COMPRESS=...     SHA-256 compression behind slhdsa-c and the direct context
#                            API
#                              soft      slhdsa-c's portable C (level 1)
#                              sdk       the SHA-256 accelerator through the SDK's
#                                        hardware_sha256 driver functions (level 2)
#                              reg       the accelerator through its registers (level 3
#                                        candidate)
#                              asm       OpenSSL's ARMv4/Thumb-2 assembly (screen only)
#                              mb        run-time selectable, for the microbenchmark
#   PQB_DUAL_CORE=0|1        Blockstream's two-core paths (default 0)
#   PQB_RUNS=N               default runs per op (default 10)
#   PQB_OPT=O2|O3            optimization level for every source (default O2)
#   PQB_LTO=1                link-time optimization
#   PQB_PLACEMENT=flash|ram|hot
#                            flash: the SDK's default binary type, code runs in place
#                                   from flash through the XIP cache (default)
#                            ram:   copy_to_ram binary, all code and read-only data copied
#                                   to SRAM at boot (the vector blob stays in flash)
#                            hot:   default binary with the hash-based scheme code and the
#                                   SHA-256 code placed in SRAM by a linker script
#                                   (ld_hot/; no source changes)
#   PQB_FALLBACK=asm         with sdk or reg: OpenSSL's Thumb-2 assembly instead of
#                            slhdsa-c's portable C for compressions the accelerator does
#                            not serve (core 1 in two-core builds; states it has not seen)
#   PQB_CTX_FAST=1           direct context API with fewer copies (the ESP32 level-3
#                            sha256_ctx_fast.c) instead of
#                            harness/linux/shim/sha256_ctx_direct.c
#   PQB_MICROBENCH=1         run the SHA-256 microbenchmark instead of the job sets
#                            (needs PQB_SLH_COMPRESS=mb)
#   PQB_FNDSA_CM4=1          c-fn-dsa with its own ARM Cortex-M4 assembly and inline
#                            assembly (FNDSA_ASM_CORTEXM4=1 and the five *_cm4.s files;
#                            labeled lattice variation). The Cortex-M33 with its DSP
#                            extension executes the ARMv7E-M instructions it uses;
#                            c-fn-dsa's failsafe check looks for __ARM_ARCH_7EM__, which
#                            this option defines for c-fn-dsa's sources only (GCC defines
#                            __ARM_ARCH_8M_MAIN__ for the M33).
#   PQB_HEAP_KB=N            FreeRTOS heap size in KiB (default 400; smaller for ram)
#   PQB_TAG=text             appended to the variant string
# Round 5 (elliptic-curve signatures, job set "ecc"):
#   PQB_ECC=1                add harness/common/op_ecc.c: ECDSA over P-521 and secp256k1
#                            with mbedTLS 3.6.6 (third_party/mbedtls, configured by
#                            harness/common/ecc/pqb_mbedtls_config.h), and ECDSA and
#                            BIP340 signatures with libsecp256k1 (third_party/secp256k1).
#                            The module and both libraries are linked into one relocatable
#                            object that exports only run_ecc_op() and pqb_ecc_env(), as
#                            in harness/linux/Makefile: the harness's direct SHA-256 API
#                            and sha512_slhdsa.c define mbedTLS function names too. Their
#                            allocations go to the FreeRTOS heap (pqb_rp_alloc.h).
#   PQB_ECC_ASM=1            mbedTLS's inline assembly (MBEDTLS_HAVE_ASM; UMAAL)
#   PQB_ECC_FIXED=1          mbedTLS's precomputed tables for multiples of the base point
#   PQB_ECC_WINDOW=N         mbedTLS's MBEDTLS_ECP_WINDOW_SIZE (default 4)
#   PQB_SECP_WINDOW=N        libsecp256k1's ECMULT_WINDOW_SIZE (default 15)
#   PQB_SECP_COMB=B,T        libsecp256k1's COMB_BLOCKS and COMB_TEETH (default 11,6)
#   PQB_ECC_WOLF=cortexm|c32 also link wolfSSL v5.9.4's ECDSA over P-521 (ops
#                            wolfssl_p521_*; third_party/wolfssl, configured by
#                            harness/common/ecc/pqb_wolfssl_settings.h) into the same
#                            object, with its single-precision code for the curve as
#                            Thumb-2 assembly for Cortex-M (cortexm) or portable C with
#                            32-bit words (c32)
#   PQB_ECC_WOLF_SMALL=1     wolfSSL's smaller and slower SP code (WOLFSSL_SP_SMALL)
#   PQB_ECC_WOLF_SMALL_STACK=1  SP's large local tables on the heap instead of the stack
#                            (WOLFSSL_SP_SMALL_STACK)
#   PQB_ECC_SRAM=table|code  table: libsecp256k1's signing table (22 KiB at the default
#                            comb) and, from round 8, the own P-521 verification's table
#                            of multiples of G (4.3 KiB) in SRAM instead of flash; code:
#                            those tables and all of the ECC object's code (mbedTLS,
#                            libsecp256k1, wolfSSL, and the own P-521 verification).
#                            Other read-only data stays in flash, libsecp256k1's
#                            verification tables included. Both rename sections of the
#                            combined object, which the SDK's linker script then places
#                            in .data (copied to SRAM at boot), and both lower the default
#                            FreeRTOS heap to 200 KiB to make room.
#   PQB_ECC_WOLF_TABLE_SRAM=1  speed exploration, with PQB_ECC_WOLF=cortexm: wolfSSL's
#                            P-521 base-point table (p521_table, 34 KiB, read whole at
#                            every lookup with a secret scalar) in SRAM as well, renamed
#                            the same way
# Round 6 (the SHRINCS draft, job sets "sbip", "sbiptree", and "sbipsl"):
#   PQB_SBIP=1               add harness/common/op_shrincs_bip.c and the draft's stateful
#                            path (harness/common/shrincs_bip/shrincs_sf.c), which
#                            PQB_PLACEMENT=hot places in SRAM with the other scheme code
# Speed exploration for SPHINCS+ 2^40 signing (the SHRINCS draft's stateless path). All
# off by default; the builds above are unchanged by them:
#   PQB_SPX_SET=1            add the job sets "spx" (SPHINCS+ 2^40 signing) and "spxk"
#                            (its key generation, signing, and verification), as on the
#                            ESP32 boards
#   PQB_TOP_LEAVES=1         the SLH-DSA sign ops pass slh_sign() the top layer's leaves,
#                            kept from key generation (harness/common/op_slh.c)
#   PQB_SLH_COMPRESS=xrp     as reg, and the SLH-DSA ops' F, H, PRF, T_l, and WOTS+ chain
#                            hashes drive the accelerator directly (sha256_compress_xrp.c,
#                            through the PQB_SLH_HOOK of harness/common/op_slh.c;
#                            PQB_XRP_HOOK=0 leaves the hook out). Adds the job set "xmb",
#                            a microbenchmark of one chain step (x_rp_mb.c).
#   PQB_XRP_DC=1             with xrp: core 1 computes hypertree leaves in software while
#                            core 0 signs (sha256_compress_xrp.c); Blockstream's own
#                            two-core paths stay off (PQB_DUAL_CORE=0)
#   PQB_XRP_PROF=1           with xrp, for diagnosis: a "#xrpprof" line after each run
#                            with the cycles of a signature's FORS part and hypertree part
#   PQB_SSF_FAST=1           with xrp and PQB_SBIP: the stateful path's unbalanced-tree
#                            leaves on the accelerator directly, and with PQB_XRP_DC core
#                            1 takes leaves from the end in software
#                            (sha256_compress_xrp.c, xrp_ssf_leaves()). Adds the job set
#                            "sbipu" (SPHINCS+ 2^40 key generation, and u255's key generation,
#                            tree, and signing).
#   PQB_SBIP_SL_SPEED=1      with PQB_SBIP: the draft's stateless ops also get the options
#                            above (PQB_TOP_LEAVES for sbip_sign_sl; the xrp hook, and
#                            with it PQB_XRP_DC, for both)
#                            (harness/common/op_shrincs_bip.c)
cmake_minimum_required(VERSION 3.13)

if(NOT DEFINED PICO_BOARD)
    set(PICO_BOARD pico2)
endif()
set(PICO_PLATFORM rp2350-arm-s)
# The board carries 16 MiB of flash (picotool info); pico2's header says 4 MiB.
set(PICO_FLASH_SIZE_BYTES 16777216)

include($ENV{PICO_SDK_PATH}/external/pico_sdk_import.cmake)
include($ENV{FREERTOS_KERNEL_PATH}/portable/ThirdParty/GCC/RP2350_ARM_NTZ/FreeRTOS_Kernel_import.cmake)

project(pqb_rp C CXX ASM)
set(CMAKE_C_STANDARD 11)

if(NOT DEFINED PQB_OPT)
    set(PQB_OPT O2)
endif()
# The SDK's default build type is Release (-O3 -DNDEBUG); the levels set -O2 or -O3 and
# keep the Release default's NDEBUG.
set(CMAKE_BUILD_TYPE Release CACHE STRING "" FORCE)
set(CMAKE_C_FLAGS_RELEASE "-${PQB_OPT} -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_CXX_FLAGS_RELEASE "-${PQB_OPT} -DNDEBUG" CACHE STRING "" FORCE)
set(CMAKE_ASM_FLAGS_RELEASE "-DNDEBUG" CACHE STRING "" FORCE)

pico_sdk_init()

set(PQB_ROOT ${CMAKE_CURRENT_LIST_DIR}/../..)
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
if(NOT DEFINED PQB_DUAL_CORE)
    set(PQB_DUAL_CORE 0)
endif()
if(NOT DEFINED PQB_PLACEMENT)
    set(PQB_PLACEMENT flash)
endif()
if(NOT DEFINED PQB_HEAP_KB)
    if(PQB_PLACEMENT STREQUAL "ram" OR PQB_ECC_SRAM)
        set(PQB_HEAP_KB 200)
    else()
        set(PQB_HEAP_KB 400)
    endif()
endif()

# --- Jade scheme sources, copied as the other harnesses copy them
file(REMOVE_RECURSE ${GEN})
file(COPY ${JADE_MAIN}/shrincs ${JADE_MAIN}/slh_dsa ${JADE_MAIN}/xmss DESTINATION ${GEN})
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
    message(FATAL_ERROR "missing ${PQB_VECTORS_FILE}")
endif()
set(MLDSA_SRCS ${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all.c
    ${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all_lowram.c)
set(FNDSA_SRCS codec.c mq.c sha3.c sysrng.c util.c kgen.c kgen_fxp.c kgen_gauss.c kgen_mp31.c
    kgen_ntru.c kgen_poly.c kgen_zint31.c sign.c sign_core.c sign_fpoly.c sign_fpr.c
    sign_sampler.c vrfy.c)
list(TRANSFORM FNDSA_SRCS PREPEND ${FNDSA_DIR}/)
set(FNDSA_DEFS "FNDSA_AVX2=0;FNDSA_SSE2=0;FNDSA_NEON=0;FNDSA_RV64D=0")
if(PQB_FNDSA_CM4)
    set(FNDSA_ASM_SRCS codec_cm4.s mq_cm4.s sha3_cm4.s sign_fpr_cm4.s sign_sampler_cm4.s)
    list(TRANSFORM FNDSA_ASM_SRCS PREPEND ${FNDSA_DIR}/)
    list(APPEND FNDSA_DEFS "FNDSA_ASM_CORTEXM4=1" "__ARM_ARCH_7EM__=1")
else()
    set(FNDSA_ASM_SRCS "")
endif()

set(BENCH_SRCS
    ${PQB_ROOT}/harness/common/common.c ${PQB_ROOT}/harness/common/op_slh.c
    ${PQB_ROOT}/harness/common/op_shrincs.c ${PQB_ROOT}/harness/common/op_xmss.c
    ${PQB_ROOT}/harness/common/op_mldsa.c ${PQB_ROOT}/harness/common/op_fndsa.c
    ${PQB_ROOT}/harness/common/vectors.c)
if(PQB_SBIP)
    list(APPEND BENCH_SRCS ${PQB_ROOT}/harness/common/op_shrincs_bip.c)
    list(APPEND SCHEME_SRCS ${PQB_ROOT}/harness/common/shrincs_bip/shrincs_sf.c)
endif()
if(PQB_CTX_FAST)
    set(CTX_SRC ${PQB_ROOT}/harness/esp-idf/main/sha256_ctx_fast.c)
else()
    set(CTX_SRC ${PQB_ROOT}/harness/linux/shim/sha256_ctx_direct.c)
endif()
if(PQB_SLH_COMPRESS STREQUAL "soft")
    set(COMPRESS_SRCS ${PQB_ROOT}/harness/linux/shim/sha256_compress_soft.c)
else()
    set(COMPRESS_SRCS ${CMAKE_CURRENT_LIST_DIR}/sha256_compress_${PQB_SLH_COMPRESS}.c)
endif()
if(PQB_SLH_COMPRESS STREQUAL "asm" OR PQB_SLH_COMPRESS STREQUAL "mb"
   OR PQB_FALLBACK STREQUAL "asm")
    list(APPEND COMPRESS_SRCS ${CMAKE_CURRENT_LIST_DIR}/sha256_armv4_thumb.S)
    # Its #include "../harness/linux/..." resolves from a directory one level below the
    # workspace root, which none of the target's include directories is
    set_source_files_properties(${CMAKE_CURRENT_LIST_DIR}/sha256_armv4_thumb.S PROPERTIES
        INCLUDE_DIRECTORIES ${PQB_ROOT}/harness)
endif()
if(PQB_SLH_COMPRESS STREQUAL "xrp")
    list(APPEND COMPRESS_SRCS ${CMAKE_CURRENT_LIST_DIR}/x_rp_mb.c)
endif()
set(RP_SRCS bench_rp.c pqb_rp_alloc.c pqb_rp_fault.c sha512_slhdsa.c vectors_blob_rp.c)
if(PQB_MICROBENCH)
    if(NOT PQB_SLH_COMPRESS STREQUAL "mb")
        message(FATAL_ERROR "PQB_MICROBENCH needs PQB_SLH_COMPRESS=mb")
    endif()
    list(APPEND RP_SRCS microbench_rp.c)
endif()

set(ECC_OBJ "")
if(PQB_ECC)
    set(MBEDTLS_DIR ${PQB_ROOT}/third_party/mbedtls)
    set(SECP_DIR ${PQB_ROOT}/third_party/secp256k1)
    if(NOT EXISTS ${MBEDTLS_DIR}/library/ecp.c OR NOT EXISTS ${SECP_DIR}/src/secp256k1.c)
        message(FATAL_ERROR "PQB_ECC=1 needs third_party/mbedtls and third_party/secp256k1")
    endif()
    if(NOT DEFINED PQB_SECP_WINDOW)
        set(PQB_SECP_WINDOW 15)
    endif()
    if(NOT DEFINED PQB_SECP_COMB)
        set(PQB_SECP_COMB "11,6")
    endif()
    string(REPLACE "," ";" SECP_COMB_LIST "${PQB_SECP_COMB}")
    list(GET SECP_COMB_LIST 0 SECP_COMB_BLOCKS)
    list(GET SECP_COMB_LIST 1 SECP_COMB_TEETH)
    file(STRINGS ${SECP_DIR}/CMakeLists.txt SECP_VERSION_LINE REGEX "^  VERSION ")
    string(REGEX REPLACE "^  VERSION " "" SECP_VERSION "${SECP_VERSION_LINE}")
    set(MBEDTLS_SRCS asn1parse.c asn1write.c bignum.c bignum_core.c bignum_mod.c
        bignum_mod_raw.c constant_time.c ecdsa.c ecp.c ecp_curves.c ecp_curves_new.c
        hmac_drbg.c md.c platform_util.c sha256.c sha512.c)
    list(TRANSFORM MBEDTLS_SRCS PREPEND ${MBEDTLS_DIR}/library/)
    set(SECP_SRCS ${SECP_DIR}/src/secp256k1.c ${SECP_DIR}/src/precomputed_ecmult.c
        ${SECP_DIR}/src/precomputed_ecmult_gen.c)
    set(WOLF_SRCS "")
    if(DEFINED PQB_ECC_WOLF AND NOT PQB_ECC_WOLF STREQUAL "")
        if(PQB_ECC_WOLF STREQUAL "cortexm")
            set(WOLF_SP_SRC sp_cortexm.c)
        elseif(PQB_ECC_WOLF STREQUAL "c32")
            set(WOLF_SP_SRC sp_c32.c)
        else()
            message(FATAL_ERROR "PQB_ECC_WOLF=${PQB_ECC_WOLF}: use cortexm or c32")
        endif()
        set(WOLF_DIR ${PQB_ROOT}/third_party/wolfssl)
        if(NOT EXISTS ${WOLF_DIR}/wolfcrypt/src/${WOLF_SP_SRC})
            message(FATAL_ERROR "missing ${WOLF_DIR}: check out wolfSSL v5.9.4")
        endif()
        set(WOLF_SRCS ecc.c sp_int.c ${WOLF_SP_SRC} wolfmath.c hmac.c sha512.c random.c)
        list(TRANSFORM WOLF_SRCS PREPEND ${WOLF_DIR}/wolfcrypt/src/)
    elseif(PQB_ECC_WOLF_SMALL OR PQB_ECC_WOLF_SMALL_STACK)
        message(FATAL_ERROR "PQB_ECC_WOLF_SMALL and PQB_ECC_WOLF_SMALL_STACK need PQB_ECC_WOLF")
    endif()
    add_library(pqb_ecc_parts OBJECT ${PQB_ROOT}/harness/common/op_ecc.c
        ${PQB_ROOT}/harness/common/ecc/p521_verify.c ${MBEDTLS_SRCS} ${SECP_SRCS}
        ${WOLF_SRCS})
    target_include_directories(pqb_ecc_parts PRIVATE ${PQB_ROOT}/harness/common/ecc
        ${MBEDTLS_DIR}/include ${SECP_DIR}/include ${PQB_ROOT}/harness/common)
    if(WOLF_SRCS)
        # Only op_ecc.c and the wolfSSL sources read these; the other parts ignore them
        target_include_directories(pqb_ecc_parts PRIVATE
            ${PQB_ROOT}/harness/common/ecc/wolfssl_user ${WOLF_DIR})
        target_compile_definitions(pqb_ecc_parts PRIVATE PQB_ECC_WOLFSSL
            WOLFSSL_USER_SETTINGS PQB_WOLF_SP=${PQB_ECC_WOLF})
        if(PQB_ECC_WOLF_SMALL)
            target_compile_definitions(pqb_ecc_parts PRIVATE PQB_WOLF_SMALL)
        endif()
        if(PQB_ECC_WOLF_SMALL_STACK)
            target_compile_definitions(pqb_ecc_parts PRIVATE PQB_WOLF_SMALL_STACK)
        endif()
    endif()
    # PQB_ECC_SRAM: sections of ecc_all.o renamed so that the SDK's linker script puts
    # them in .data. -fdata-sections gives the signing table a section of its own.
    set(ECC_RENAME "")
    if(PQB_ECC_SRAM)
        if(NOT PQB_ECC_SRAM MATCHES "^(table|code)$")
            message(FATAL_ERROR "PQB_ECC_SRAM=${PQB_ECC_SRAM}: use table or code")
        endif()
        set_source_files_properties(${SECP_DIR}/src/precomputed_ecmult_gen.c PROPERTIES
            COMPILE_OPTIONS -fdata-sections)
        list(APPEND ECC_RENAME
            --rename-section .rodata.secp256k1_ecmult_gen_prec_table=.data.pqb_secp_gen)
        # round 8: the own P-521 verification's table of multiples of G (4.3 KB)
        set_source_files_properties(${PQB_ROOT}/harness/common/ecc/p521_verify.c
            PROPERTIES COMPILE_OPTIONS -fdata-sections)
        list(APPEND ECC_RENAME --rename-section .rodata.G_TABLE=.data.pqb_p521v_g)
        if(PQB_ECC_SRAM STREQUAL "code")
            list(APPEND ECC_RENAME --rename-section .text=.time_critical.pqb_ecc)
        endif()
    endif()
    if(PQB_ECC_WOLF_TABLE_SRAM)
        if(NOT PQB_ECC_WOLF STREQUAL "cortexm")
            message(FATAL_ERROR "PQB_ECC_WOLF_TABLE_SRAM needs PQB_ECC_WOLF=cortexm")
        endif()
        set_source_files_properties(${WOLF_DIR}/wolfcrypt/src/sp_cortexm.c PROPERTIES
            COMPILE_OPTIONS -fdata-sections)
        list(APPEND ECC_RENAME --rename-section .rodata.p521_table=.data.pqb_wolf_p521)
    endif()
    target_compile_definitions(pqb_ecc_parts PRIVATE
        MBEDTLS_CONFIG_FILE="pqb_mbedtls_config.h"
        ENABLE_MODULE_EXTRAKEYS=1 ENABLE_MODULE_SCHNORRSIG=1
        ECMULT_WINDOW_SIZE=${PQB_SECP_WINDOW} COMB_BLOCKS=${SECP_COMB_BLOCKS}
        COMB_TEETH=${SECP_COMB_TEETH}
        PQB_SECP_WINDOW=${PQB_SECP_WINDOW} PQB_SECP_COMB_BLOCKS=${SECP_COMB_BLOCKS}
        PQB_SECP_COMB_TEETH=${SECP_COMB_TEETH} PQB_SECP_VERSION="${SECP_VERSION}")
    if(PQB_ECC_ASM)
        target_compile_definitions(pqb_ecc_parts PRIVATE PQB_MBEDTLS_ASM=1)
    endif()
    if(PQB_ECC_FIXED)
        target_compile_definitions(pqb_ecc_parts PRIVATE PQB_MBEDTLS_FIXED=1)
    endif()
    if(DEFINED PQB_ECC_WINDOW)
        target_compile_definitions(pqb_ecc_parts PRIVATE PQB_MBEDTLS_WINDOW=${PQB_ECC_WINDOW})
    endif()
    target_compile_options(pqb_ecc_parts PRIVATE -Wno-unused-function
        -include ${CMAKE_CURRENT_LIST_DIR}/pqb_rp_alloc.h)
    set(ECC_OBJ ${CMAKE_BINARY_DIR}/ecc_all.o)
    add_custom_command(OUTPUT ${ECC_OBJ}
        COMMAND ${CMAKE_C_COMPILER} -r -nostdlib -o ${ECC_OBJ}.tmp
            $<TARGET_OBJECTS:pqb_ecc_parts>
        COMMAND ${CMAKE_OBJCOPY} --keep-global-symbol=run_ecc_op
            --keep-global-symbol=pqb_ecc_env --keep-global-symbol=p521v_begin
            --keep-global-symbol=p521v_g_part --keep-global-symbol=p521v_q_part
            --keep-global-symbol=p521v_end ${ECC_RENAME} ${ECC_OBJ}.tmp ${ECC_OBJ}
        COMMAND ${CMAKE_COMMAND} -E remove ${ECC_OBJ}.tmp
        DEPENDS pqb_ecc_parts $<TARGET_OBJECTS:pqb_ecc_parts>
        COMMAND_EXPAND_LISTS VERBATIM)
    set_source_files_properties(${ECC_OBJ} PROPERTIES EXTERNAL_OBJECT TRUE GENERATED TRUE)
endif()

add_executable(pqb_rp ${RP_SRCS} ${COMPRESS_SRCS} ${CTX_SRC} ${BENCH_SRCS} ${SCHEME_SRCS}
    ${MLDSA_SRCS} ${FNDSA_SRCS} ${FNDSA_ASM_SRCS} ${ECC_OBJ})
if(PQB_ECC)
    # own_p521_verify_dual's worker, a FreeRTOS task on core 1, outside ecc_all.o for the
    # FreeRTOS headers; it calls the four split functions that ecc_all.o keeps global
    target_sources(pqb_rp PRIVATE ${PQB_ROOT}/harness/common/ecc/p521v_dual.c)
endif()

target_include_directories(pqb_rp PRIVATE
    ${CMAKE_CURRENT_LIST_DIR}            # FreeRTOSConfig.h, pqb_rp_alloc.h
    ${CMAKE_CURRENT_LIST_DIR}/shim       # freertos/, esp_timer.h, esp_attr.h, random.h, ...
    ${PQB_ROOT}/harness/linux/shim_direct        # mbedtls/sha256.h: the direct SHA-256 API
    ${GEN} ${PQB_ROOT}/harness/common ${FNDSA_DIR})

set_source_files_properties(vectors_blob_rp.c PROPERTIES
    COMPILE_DEFINITIONS "PQB_VECTORS_FILE=\"${PQB_VECTORS_FILE}\""
    OBJECT_DEPENDS ${PQB_VECTORS_FILE})
set_source_files_properties(${PQB_ROOT}/harness/common/vectors.c PROPERTIES
    COMPILE_DEFINITIONS PQB_HAVE_VECTORS=1
    OBJECT_DEPENDS ${PQB_VECTORS_FILE})
# common.c takes its clock from esp_timer_get_time() under ESP_PLATFORM; shim/esp_timer.h
# supplies that function from the SDK's time_us_64() (the 1 MHz system timer).
set_source_files_properties(${PQB_ROOT}/harness/common/common.c PROPERTIES
    COMPILE_DEFINITIONS ESP_PLATFORM=1)
set_source_files_properties(${MLDSA_SRCS} PROPERTIES
    COMPILE_DEFINITIONS "MLD_CONFIG_FILE=\"pqb_mldsa_config.h\""
    INCLUDE_DIRECTORIES "${PQB_ROOT}/harness/common/lattice;${MLDSA_DIR}"
    OBJECT_DEPENDS "${PQB_ROOT}/harness/common/lattice/pqb_mldsa_config.h;${PQB_ROOT}/harness/common/lattice/pqb_mldsa_all.c")
set_source_files_properties(${FNDSA_SRCS} PROPERTIES
    COMPILE_DEFINITIONS "${FNDSA_DEFS}"
    COMPILE_OPTIONS "-w")
if(PQB_FNDSA_CM4)
    # The .s files start with ".cpu cortex-m4", which leaves the assembler without an FPU;
    # they use the FPU's registers as scratch storage (vmov), so name the M33's
    # single-precision FPU for them.
    set_source_files_properties(${FNDSA_ASM_SRCS} PROPERTIES
        COMPILE_OPTIONS "-Wa,-mfpu=fpv5-sp-d16")
endif()
# The harness's allocations go to the FreeRTOS heap, where they are counted with the task
# stacks (pqb_rp_alloc.h); only harness code allocates.
set_source_files_properties(${BENCH_SRCS} bench_rp.c microbench_rp.c PROPERTIES
    COMPILE_OPTIONS "-include;${CMAKE_CURRENT_LIST_DIR}/pqb_rp_alloc.h")

if(PQB_DUAL_CORE)
    set(PQB_CORES dual-core)
else()
    set(PQB_CORES single-core)
endif()
set(PQB_VARIANT_STR
    "shrincs-${PQB_SHRINCS} compress-${PQB_SLH_COMPRESS} sha-api-direct ${PQB_CORES}")
if(DEFINED PQB_TAG AND NOT PQB_TAG STREQUAL "")
    string(APPEND PQB_VARIANT_STR " ${PQB_TAG}")
endif()

target_compile_definitions(pqb_rp PRIVATE
    SHRINCS_${PQB_SHRINCS} PQB_RUNS=${PQB_RUNS} PQB_SHA_API_DIRECT=1
    PQB_VARIANT="${PQB_VARIANT_STR}" PQB_OPT_STR="${PQB_OPT}"
    PQB_PLACEMENT_STR="${PQB_PLACEMENT}" PQB_HEAP_KB=${PQB_HEAP_KB}
    PICO_FLASH_SIZE_BYTES=16777216
    PICO_STDIO_USB_CONNECT_WAIT_TIMEOUT_MS=0)
if(PQB_DUAL_CORE)
    target_compile_definitions(pqb_rp PRIVATE PQB_DUAL_CORE=1)
endif()
if(PQB_ECC)
    target_compile_definitions(pqb_rp PRIVATE PQB_ECC=1)
    if(WOLF_SRCS)
        target_compile_definitions(pqb_rp PRIVATE PQB_ECC_WOLFSSL=1)  # bench_rp.c's jobs
    endif()
endif()
if(PQB_SBIP)
    target_compile_definitions(pqb_rp PRIVATE PQB_SBIP=1)
endif()
if(PQB_SPX_SET)
    target_compile_definitions(pqb_rp PRIVATE PQB_SPX_SET=1)
endif()
if(PQB_TOP_LEAVES)
    target_compile_definitions(pqb_rp PRIVATE PQB_TOP_LEAVES=1)
endif()
if(PQB_SBIP_SL_SPEED)
    target_compile_definitions(pqb_rp PRIVATE PQB_SBIP_SL_SPEED=1)
endif()
if(PQB_SLH_COMPRESS STREQUAL "xrp")
    target_compile_definitions(pqb_rp PRIVATE PQB_XRP=1)
    if(NOT DEFINED PQB_XRP_HOOK OR PQB_XRP_HOOK)
        target_compile_definitions(pqb_rp PRIVATE PQB_SLH_HOOK=1)
    endif()
    if(PQB_XRP_DC)
        target_compile_definitions(pqb_rp PRIVATE PQB_XRP_DC=1)
    endif()
    if(PQB_XRP_PROF)
        target_compile_definitions(pqb_rp PRIVATE PQB_XRP_PROF=1)
    endif()
    if(PQB_SSF_FAST)
        if(NOT PQB_SBIP)
            message(FATAL_ERROR "PQB_SSF_FAST needs PQB_SBIP=1")
        endif()
        target_compile_definitions(pqb_rp PRIVATE PQB_SSF_LEAVES=xrp_ssf_leaves)
    endif()
elseif(PQB_XRP_DC OR PQB_SSF_FAST)
    message(FATAL_ERROR "PQB_XRP_DC and PQB_SSF_FAST need PQB_SLH_COMPRESS=xrp")
endif()
if(PQB_FALLBACK STREQUAL "asm")
    target_compile_definitions(pqb_rp PRIVATE PQB_RPH_SOFT_FN=sha2_256_compress_asm)
endif()
if(PQB_MICROBENCH)
    target_compile_definitions(pqb_rp PRIVATE PQB_MICROBENCH=1)
endif()
if(PQB_LTO)
    # Link-time optimization over the benchmark's own sources (scheme, lattice, harness,
    # SHA-256 code). The SDK's and FreeRTOS's sources stay out: with them included, an
    # LTRANS unit failed to assemble ("offset out of range").
    target_compile_definitions(pqb_rp PRIVATE PQB_LTO=1)
    set_property(SOURCE bench_rp.c pqb_rp_alloc.c sha512_slhdsa.c ${COMPRESS_SRCS} ${CTX_SRC}
        ${BENCH_SRCS} ${SCHEME_SRCS} ${MLDSA_SRCS} ${FNDSA_SRCS}
        APPEND PROPERTY COMPILE_OPTIONS -flto)
    target_link_options(pqb_rp PRIVATE -flto -${PQB_OPT})
endif()
# wots_c.c includes freertos/task.h first; the ESP32 harness forces FreeRTOS.h in first
# too
set_source_files_properties(${SCHEME_SRCS} PROPERTIES
    COMPILE_OPTIONS "-include;${CMAKE_CURRENT_LIST_DIR}/shim/freertos/FreeRTOS.h")
target_compile_options(pqb_rp PRIVATE
    $<$<COMPILE_LANGUAGE:C>:-Wno-unused-function -Wno-unused-variable
    -Wno-unused-but-set-variable -Wno-maybe-uninitialized -Wno-format>)

target_link_libraries(pqb_rp PRIVATE pico_stdlib pico_multicore pico_rand hardware_sha256
    hardware_dma hardware_clocks hardware_watchdog FreeRTOS-Kernel FreeRTOS-Kernel-Heap4)

pico_enable_stdio_usb(pqb_rp 1)
pico_enable_stdio_uart(pqb_rp 0)

if(PQB_PLACEMENT STREQUAL "ram")
    pico_set_binary_type(pqb_rp copy_to_ram)
elseif(PQB_PLACEMENT STREQUAL "hot")
    # ld_hot/ overrides two pieces of the SDK's default linker script: the objects it
    # names are left out of the flash .text and .rodata output sections, so the SDK's own
    # rule moves them into .data, which the boot code copies to SRAM (as ESP-IDF's linker
    # fragments place code in IRAM; harness/esp-idf/main/pqb_iram.lf lists the same
    # objects)
    pico_add_linker_script_override_path(pqb_rp ${CMAKE_CURRENT_LIST_DIR}/ld_hot
        FILES default_text_excludes.incl default_rodata_excludes.incl)
elseif(NOT PQB_PLACEMENT STREQUAL "flash")
    message(FATAL_ERROR "unknown PQB_PLACEMENT ${PQB_PLACEMENT}")
endif()

pico_set_program_name(pqb_rp "pqb_rp")
pico_add_extra_outputs(pqb_rp)
