idf_component_register(
    SRCS "storage.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES nvs_flash esp_timer esp_hw_support log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
