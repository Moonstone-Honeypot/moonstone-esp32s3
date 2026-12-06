idf_component_register(
    SRCS "json_writer.c" "event_schema.c"
    INCLUDE_DIRS "include"
    REQUIRES detect)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
