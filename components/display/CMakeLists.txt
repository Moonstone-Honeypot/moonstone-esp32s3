idf_component_register(
    SRCS "display.c" "font5x7.c" "idle_screen.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES epaper espressif__qrcode log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
