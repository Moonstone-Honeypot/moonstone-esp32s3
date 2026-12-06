# auth_core.c is pure C (host-tested, test_auth); auth.c is the IDF glue.
idf_component_register(
    SRCS "auth_core.c" "auth.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES settings event detect decoy_core engine_http req_parse webui netmgr lwip esp_hw_support esp_timer freertos log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
