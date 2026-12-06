idf_component_register(
    SRCS "engine_ssh.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common packs decoy_core
    PRIV_REQUIRES storage esp_timer freertos esp_hw_support log wolfssl__wolfssh wolfssl__wolfssl)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
