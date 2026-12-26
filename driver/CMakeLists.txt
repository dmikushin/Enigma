# enigma-decompile-one: the C of one function of an ELF file, for use in a pipeline.
include(GNUInstallDirs)
set(ENIGMA_INSTALL_DATADIR "${CMAKE_INSTALL_DATADIR}/enigma")
file(RELATIVE_PATH ENIGMA_DRIVER_SPECS_FROM_BIN
    "/prefix/${CMAKE_INSTALL_BINDIR}" "/prefix/${ENIGMA_INSTALL_DATADIR}/sleigh")

add_executable(enigma-decompile-one enigma-decompile-one.cpp)
target_link_libraries(enigma-decompile-one PRIVATE enigma_engine)
target_include_directories(enigma-decompile-one SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma-decompile-one PRIVATE
    ENIGMA_DRIVER_SPECS_FROM_BIN="${ENIGMA_DRIVER_SPECS_FROM_BIN}")
enigma_apply_warning_policy(enigma-decompile-one)

# The test needs an x86-64 ELF file, which only such a host builds without a cross compiler.
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_SYSTEM_PROCESSOR STREQUAL "x86_64")
    add_executable(enigma_driver_sample test/sample.c)
    target_compile_options(enigma_driver_sample PRIVATE -O1 -fno-pie -fno-stack-protector)
    target_link_options(enigma_driver_sample PRIVATE
        -nostdlib -static -no-pie -Wl,-e,requested_function)
    add_test(NAME enigma_driver COMMAND ${CMAKE_COMMAND}
        -DDRIVER=$<TARGET_FILE:enigma-decompile-one>
        -DNM=${CMAKE_NM}
        -DELF=$<TARGET_FILE:enigma_driver_sample>
        -P ${CMAKE_CURRENT_SOURCE_DIR}/test/driver.cmake)
    add_test(NAME enigma_driver_damaged_specs COMMAND ${CMAKE_COMMAND}
        -DDRIVER=$<TARGET_FILE:enigma-decompile-one>
        -DNM=${CMAKE_NM}
        -DELF=$<TARGET_FILE:enigma_driver_sample>
        -DSPECS=${ENIGMA_SLEIGH_DIR}/x86
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/damaged_specs
        -P ${CMAKE_CURRENT_SOURCE_DIR}/test/damaged_specs.cmake)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/install.cmake)
