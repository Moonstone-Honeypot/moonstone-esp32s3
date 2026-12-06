idf_component_register(
    SRCS "banner.c" "engine_banner.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common packs decoy_core
    PRIV_REQUIRES log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
