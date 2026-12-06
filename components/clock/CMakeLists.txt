idf_component_register(
    SRCS "clock.c"
    INCLUDE_DIRS "include"
    REQUIRES event
    PRIV_REQUIRES lwip esp_netif esp_timer log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
