idf_component_register(
    SRCS "webui.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES clock esp_http_server esp_app_format heap detect event hostid netmgr packs storage voice log
    EMBED_TXTFILES "www/index.html" "www/app.js")

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
