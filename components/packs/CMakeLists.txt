idf_component_register(
    SRCS "pack.c" "intel.c" "packs.c"
    INCLUDE_DIRS "include"
    REQUIRES esp_common detect
    PRIV_REQUIRES log)

target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)

# Compile packs/ (YAML) for the configured persona into packs.bin and embed it.
# packc validates everything; a bad pack fails the build, not the device.
idf_build_get_property(python PYTHON)
idf_build_get_property(project_dir PROJECT_DIR)
set(packs_src ${project_dir}/packs)
set(packs_bin ${CMAKE_CURRENT_BINARY_DIR}/packs.bin)
file(GLOB_RECURSE pack_files CONFIGURE_DEPENDS ${packs_src}/*)
add_custom_command(
    OUTPUT ${packs_bin}
    COMMAND ${python} ${project_dir}/tools/packc.py --packs ${packs_src}
            --persona ${CONFIG_MOONSTONE_PERSONA} --out ${packs_bin}
    DEPENDS ${project_dir}/tools/packc.py ${pack_files} ${SDKCONFIG_HEADER}
    COMMENT "packc: compiling persona ${CONFIG_MOONSTONE_PERSONA}"
    VERBATIM)
add_custom_target(moonstone_packs DEPENDS ${packs_bin})
add_dependencies(${COMPONENT_LIB} moonstone_packs)
target_add_binary_data(${COMPONENT_LIB} ${packs_bin} BINARY)

# LAN intel (vendors by MAC prefix, scan-back ports): its own blob, > 64 KB format.
set(intel_bin ${CMAKE_CURRENT_BINARY_DIR}/intel.bin)
add_custom_command(
    OUTPUT ${intel_bin}
    COMMAND ${python} ${project_dir}/tools/packc.py --packs ${packs_src} --intel-out ${intel_bin}
    DEPENDS ${project_dir}/tools/packc.py ${pack_files}
    COMMENT "packc: compiling LAN intel"
    VERBATIM)
add_custom_target(moonstone_intel DEPENDS ${intel_bin})
add_dependencies(${COMPONENT_LIB} moonstone_intel)
target_add_binary_data(${COMPONENT_LIB} ${intel_bin} BINARY)
