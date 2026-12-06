idf_component_register(
    SRCS "http_login.c" "engine_http.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common packs decoy_core req_parse
    PRIV_REQUIRES esp_hw_support log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
