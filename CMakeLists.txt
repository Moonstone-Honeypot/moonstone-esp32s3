cmake_minimum_required(VERSION 3.16)

# Decoy services live one level deeper than the default component search.
set(EXTRA_COMPONENT_DIRS ${CMAKE_CURRENT_LIST_DIR}/components/decoys)

include($ENV{IDF_PATH}/tools/cmake/project.cmake)

# wolfSSL: software crypto only (its ESP32 hardware port predates IDF 6.1).
# Set for EVERY component so wolfSSL, wolfSSH and our engine agree on struct
# layouts (e.g. wc_Sha512 differs between the hardware and software builds).
idf_build_set_property(COMPILE_DEFINITIONS "NO_ESP32_CRYPT" APPEND)
idf_build_set_property(COMPILE_DEFINITIONS "NO_WOLFSSL_ESP32_CRYPT_HASH" APPEND)
idf_build_set_property(COMPILE_DEFINITIONS "NO_WOLFSSL_ESP32_CRYPT_AES" APPEND)
idf_build_set_property(COMPILE_DEFINITIONS "NO_WOLFSSL_ESP32_CRYPT_RSA_PRI" APPEND)
# Every user of wolfSSL headers must read the same user_settings.h (its
# ESP-IDF defaults also turn on timing-attack hardening: TFM/ECC_TIMING_RESISTANT).
idf_build_set_property(COMPILE_DEFINITIONS "WOLFSSL_USER_SETTINGS" APPEND)
project(moonstone-web)

# Inject decoy_core's TCP hook into lwIP: detects every completed handshake on
# a decoy port, even when the peer resets before accept() (nmap -sT).
idf_component_get_property(lwip lwip COMPONENT_LIB)
target_compile_options(${lwip} PRIVATE "-I${PROJECT_DIR}/components/decoys/decoy_core/include")
target_compile_definitions(${lwip} PRIVATE "ESP_IDF_LWIP_HOOK_FILENAME=\"decoy_lwip_hook.h\"")
# ...and its ARP tap (hostid, D-24: ARP from watched suspects and the gateway only).
target_compile_definitions(${lwip} PRIVATE "LWIP_ARP_FILTER_NETIF=1")

# wolfSSL 5.8.2 uses `thread_local` as an identifier, a keyword in GCC 15's
# default C23 mode: build that one component as C17. Remove once upstream
# supports C23 (check on each wolfssl/wolfssl update).
idf_component_get_property(wolfssl wolfssl__wolfssl COMPONENT_LIB)
target_compile_options(${wolfssl} PRIVATE "$<$<COMPILE_LANGUAGE:C>:-std=gnu17>")
