idf_component_register(
    SRCS "telnet_proto.c" "line_login.c" "engine_line_login.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common packs decoy_core
    PRIV_REQUIRES esp_hw_support log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
