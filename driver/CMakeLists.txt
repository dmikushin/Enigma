# enigma-decompile-one: the C of one function of an ELF file, for use in a pipeline.
# It is a command line for the library in ../api, which finds the specifications.
include(GNUInstallDirs)
set(ENIGMA_INSTALL_DATADIR "${CMAKE_INSTALL_DATADIR}/enigma")

add_executable(enigma-decompile-one enigma-decompile-one.cpp)
target_link_libraries(enigma-decompile-one PRIVATE enigma_decompiler)
file(RELATIVE_PATH libraries "/prefix/${CMAKE_INSTALL_BINDIR}" "/prefix/${CMAKE_INSTALL_LIBDIR}")
set_target_properties(enigma-decompile-one PROPERTIES INSTALL_RPATH "$ORIGIN/${libraries}")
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
    # The PLT entry of atoi is a thunk for the loader. A call of it needs the prototype of the import, which the
    # bridge gives to a thunk since fc84d062; without that commit this prints atoi().
    add_test(NAME enigma_driver_thunk_prototype COMMAND enigma-decompile-one ${CMAKE_SOURCE_DIR}/tests/corpus/loader/thunk.elf 401113)
    set_tests_properties(enigma_driver_thunk_prototype PROPERTIES PASS_REGULAR_EXPRESSION "= atoi\\(param_1\\);")
    add_executable(enigma_driver_repeated_calls test/repeated_calls.cpp)
    target_link_libraries(enigma_driver_repeated_calls PRIVATE enigma_decompiler)
    add_executable(enigma_driver_library_names test/library_names.c)
    target_compile_options(enigma_driver_library_names PRIVATE -O1 -fno-pie -fno-stack-protector -ffreestanding)
    target_link_options(enigma_driver_library_names PRIVATE -nostdlib -static -no-pie -Wl,-e,_strdup)
    set(data ${CMAKE_SOURCE_DIR}/tests)
    add_test(NAME enigma_driver_repeated_calls COMMAND ${CMAKE_COMMAND}
        -DDRIVER=$<TARGET_FILE:enigma-decompile-one>
        -DREPEATED=$<TARGET_FILE:enigma_driver_repeated_calls>
        -DNM=${CMAKE_NM}
        -DELFS=$<TARGET_FILE:enigma_driver_sample>,$<TARGET_FILE:enigma_driver_library_names>,${data}/data/onefunc.elf,${data}/corpus/sysv/ints.elf,${data}/corpus/sysv/floats.elf,${data}/corpus/sysv/structs.elf,${data}/corpus/x64_dyn.elf
        -DWORK=${CMAKE_CURRENT_BINARY_DIR}/repeated_calls
        -P ${CMAKE_CURRENT_SOURCE_DIR}/test/repeated_calls.cmake)
    add_executable(enigma_test_damaged_sla test/damaged_sla.cpp)
    target_include_directories(enigma_test_damaged_sla SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
    target_link_libraries(enigma_test_damaged_sla PRIVATE decompiler ZLIB::ZLIB)
    add_test(NAME enigma_driver_damaged_sla COMMAND enigma_test_damaged_sla $<TARGET_FILE:enigma-decompile-one>
        ${CMAKE_SOURCE_DIR}/tests/data/onefunc.elf 402000 ${ENIGMA_SLEIGH_DIR} ${CMAKE_CURRENT_BINARY_DIR}/damaged_sla)
endif()

include(${CMAKE_CURRENT_SOURCE_DIR}/install.cmake)
