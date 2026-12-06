# Spoken alarm (CONFIG_MOONSTONE_VOICE): beep + announcement per alarm, e12nano voice.
# Third-party parts are fetched by tools/fetch_voice.sh (not committed).
# Requirements are the same either way: IDF resolves them before Kconfig.
set(reqs alarm esp_timer heap freertos log)
if(NOT CONFIG_MOONSTONE_VOICE)
    idf_component_register(SRCS "voice_off.c" INCLUDE_DIRS "include" REQUIRES esp_common
                           PRIV_REQUIRES ${reqs})
    return()
endif()

if(NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/third_party/snt_nano.c
   OR NOT EXISTS ${CMAKE_CURRENT_LIST_DIR}/data/model_q8.bin)
    message(FATAL_ERROR "CONFIG_MOONSTONE_VOICE: run tools/fetch_voice.sh first "
                        "(or turn the voice off in menuconfig: Moonstone voice)")
endif()

idf_component_register(
    SRCS "voice.c" "voice_level.c" "announce.c"
         "third_party/snt_nano.c" "third_party/snt_kernels_ref.c"
         "third_party/snt_kernels_esp32s3.c" "third_party/snt_matvec_esp32s3_asm.c"
         "third_party/snt_port_esphome.c"
         "third_party/nano_lex_g2p.c" "third_party/nano_lex_tables.c"
    INCLUDE_DIRS "include"
    PRIV_INCLUDE_DIRS "third_party"
    REQUIRES esp_common
    PRIV_REQUIRES ${reqs}
    LDFRAGMENTS "linker.lf"
    EMBED_FILES "data/front_q8.bin" "data/model_q8.bin"
                "data/r00_ids.bin" "data/r00_durs.bin" "data/r00_audio.bin")

# The sentences: packs/voice/announcements.yaml, checked and turned into a C
# table by tools/voicegen.py. A bad file fails the build, not the device.
idf_build_get_property(python PYTHON)
idf_build_get_property(project_dir PROJECT_DIR)
set(ann_h ${CMAKE_CURRENT_BINARY_DIR}/announce_table.h)
file(GLOB trap_files CONFIGURE_DEPENDS ${project_dir}/packs/traps/*/trap.yaml)
add_custom_command(
    OUTPUT ${ann_h}
    COMMAND ${python} ${project_dir}/tools/voicegen.py --packs ${project_dir}/packs
            --ident ${project_dir}/components/detect/ident.c --out ${ann_h}
    DEPENDS ${project_dir}/tools/voicegen.py ${project_dir}/packs/voice/announcements.yaml
            ${project_dir}/components/detect/ident.c ${trap_files}
    COMMENT "voicegen: alarm announcements"
    VERBATIM)
add_custom_target(moonstone_announce DEPENDS ${ann_h})
add_dependencies(${COMPONENT_LIB} moonstone_announce)
target_include_directories(${COMPONENT_LIB} PRIVATE ${CMAKE_CURRENT_BINARY_DIR})
set_source_files_properties(announce.c PROPERTIES OBJECT_DEPENDS ${ann_h})

# Our code: strict. Third-party sources keep their own warning level; all -O2.
set_source_files_properties(voice.c voice_level.c announce.c PROPERTIES COMPILE_OPTIONS "-Wall;-Wextra;-Werror")
target_compile_options(${COMPONENT_LIB} PRIVATE -O2)
# Gold dictionary only (1.5 MB of flash); silver would add another 1.5 MB.
target_compile_definitions(${COMPONENT_LIB} PRIVATE FSD_FAST_MATH NANO_LEX_WITH_SILVER=0)
