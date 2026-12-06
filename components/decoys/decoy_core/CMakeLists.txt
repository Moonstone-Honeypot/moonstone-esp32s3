idf_component_register(
    SRCS "decoy_core.c"
    INCLUDE_DIRS "include"
    REQUIRES detect esp_common
    PRIV_REQUIRES lwip esp_timer esp_hw_support freertos heap log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
