idf_component_register(
    SRCS "main.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES settings auth board alarm clock voice storage netmgr detect decoy_core engine_line_login engine_banner engine_ssh engine_http engine_rtsp engine_adb packs hostid display webui esp_netif esp_event freertos log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
