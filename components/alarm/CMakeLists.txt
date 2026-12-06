set(srcs "alarm.c")
if(CONFIG_MOONSTONE_ALARM_SPEAKER)
    list(APPEND srcs "speaker.c")
endif()

idf_component_register(
    SRCS ${srcs}
    INCLUDE_DIRS "include"
    REQUIRES esp_common
    PRIV_REQUIRES board esp_timer esp_driver_gpio esp_driver_i2c esp_driver_i2s freertos log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
