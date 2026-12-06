# settings_core.c is pure C (host-tested, test_settings); settings.c is the IDF glue.
idf_component_register(
    SRCS "settings_core.c" "settings.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common event
    PRIV_REQUIRES storage nvs_flash freertos log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
