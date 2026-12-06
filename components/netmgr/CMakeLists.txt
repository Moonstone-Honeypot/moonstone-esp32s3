idf_component_register(
    SRCS "netmgr.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_netif
    PRIV_REQUIRES esp_wifi esp_event esp_timer lwip log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
