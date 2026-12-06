idf_component_register(
    SRCS "lanparse.c" "webparse.c" "tcpfp.c" "ident_core.c" "hostid_core.c" "gateway_core.c" "scanback.c" "hostid.c"
    INCLUDE_DIRS "include"
    REQUIRES detect event packs esp_common
    PRIV_REQUIRES decoy_core netmgr storage esp_netif esp_timer lwip freertos log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
