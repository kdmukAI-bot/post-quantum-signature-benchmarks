cmake_minimum_required(VERSION 3.16)
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
# Round 5: PQB_ECC_WINDOW=N sets mbedTLS's MBEDTLS_ECP_WINDOW_SIZE for the whole build.
# ESP-IDF's esp_config.h leaves it at mbedTLS's default (4), and has no Kconfig option.
if(DEFINED PQB_ECC_WINDOW)
    idf_build_set_property(COMPILE_DEFINITIONS "MBEDTLS_ECP_WINDOW_SIZE=${PQB_ECC_WINDOW}"
        APPEND)
endif()
project(pq_esp_bench)
