cmake_minimum_required(VERSION 3.16)
project(enigma-engine VERSION 0.1.0 LANGUAGES CXX C)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(ENIGMA_SLEIGH_DIR "${CMAKE_CURRENT_SOURCE_DIR}/sleigh" CACHE PATH "Root directory for compiled SLEIGH specs")

# Dependencies are located through the platform's normal mechanisms: pkg-config
# when a module is installed, otherwise CMake's default search paths. An
# explicit -D<VAR>=... on the command line still wins because find_*() skips
# variables that are already set.
find_package(PkgConfig QUIET)

# Capstone
if(PkgConfig_FOUND)
    pkg_check_modules(CAPSTONE_PC QUIET capstone)
endif()
if(CAPSTONE_PC_FOUND)
    if(NOT CAPSTONE_INCLUDE_DIR)
        # capstone.pc publishes -I<prefix>/include/capstone (for #include
        # <capstone.h>), but this tree includes <capstone/capstone.h>, so the
        # parent directory is the one that has to be added to the target.
        get_filename_component(_capstone_pc_include_parent "${CAPSTONE_PC_INCLUDE_DIRS}" DIRECTORY)
        if(EXISTS "${_capstone_pc_include_parent}/capstone/capstone.h")
            set(CAPSTONE_INCLUDE_DIR "${_capstone_pc_include_parent}")
        else()
            set(CAPSTONE_INCLUDE_DIR ${CAPSTONE_PC_INCLUDE_DIRS})
        endif()
    endif()
    if(NOT CAPSTONE_LIBRARY)
        set(CAPSTONE_LIBRARY ${CAPSTONE_PC_LINK_LIBRARIES})
    endif()
endif()
find_path(CAPSTONE_INCLUDE_DIR NAMES capstone/capstone.h)
find_library(CAPSTONE_LIBRARY NAMES capstone libcapstone)
if(NOT CAPSTONE_INCLUDE_DIR OR NOT CAPSTONE_LIBRARY)
    message(FATAL_ERROR "Capstone was not found. Set CAPSTONE_INCLUDE_DIR/CAPSTONE_LIBRARY.")
endif()

# SQLite3
if(PkgConfig_FOUND)
    pkg_check_modules(SQLITE3_PC QUIET sqlite3)
endif()
if(SQLITE3_PC_FOUND)
    if(NOT SQLITE3_INCLUDE_DIR)
        set(SQLITE3_INCLUDE_DIR ${SQLITE3_PC_INCLUDE_DIRS})
    endif()
    if(NOT SQLITE3_LIBRARY)
        set(SQLITE3_LIBRARY ${SQLITE3_PC_LINK_LIBRARIES})
    endif()
endif()
find_path(SQLITE3_INCLUDE_DIR NAMES sqlite3.h)
find_library(SQLITE3_LIBRARY NAMES sqlite3 libsqlite3)
if(NOT SQLITE3_INCLUDE_DIR OR NOT SQLITE3_LIBRARY)
    message(FATAL_ERROR "SQLite3 was not found. Set SQLITE3_INCLUDE_DIR/SQLITE3_LIBRARY.")
endif()

# LMDB
if(PkgConfig_FOUND)
    pkg_check_modules(LMDB_PC QUIET lmdb)
endif()
if(LMDB_PC_FOUND)
    if(NOT LMDB_INCLUDE_DIR)
        set(LMDB_INCLUDE_DIR ${LMDB_PC_INCLUDE_DIRS})
    endif()
    if(NOT LMDB_LIBRARY)
        set(LMDB_LIBRARY ${LMDB_PC_LINK_LIBRARIES})
    endif()
endif()
find_path(LMDB_INCLUDE_DIR NAMES lmdb.h)
find_library(LMDB_LIBRARY NAMES lmdb liblmdb)
if(NOT LMDB_INCLUDE_DIR OR NOT LMDB_LIBRARY)
    message(FATAL_ERROR "LMDB was not found. Set LMDB_INCLUDE_DIR/LMDB_LIBRARY.")
endif()

# ZLIB (used by the Gzf/zip import reader)
find_package(ZLIB REQUIRED)

# nlohmann/json (header-only JSON library for ingest tools)
find_package(nlohmann_json QUIET)
if(NOT nlohmann_json_FOUND)
    include(FetchContent)
    FetchContent_Declare(
        nlohmann_json
        GIT_REPOSITORY https://github.com/nlohmann/json.git
        GIT_TAG v3.11.3
        GIT_SHALLOW TRUE
    )
    FetchContent_MakeAvailable(nlohmann_json)
    message(STATUS "nlohmann/json fetched")
else()
    message(STATUS "nlohmann/json found (system)")
endif()

# FlatBuffers: CMake config package when installed (exports flatbuffers::flatc
# plus flatbuffers::flatbuffers, or flatbuffers::flatbuffers_shared in distro
# builds), otherwise the default find_path/find_library/find_program search.
find_package(flatbuffers CONFIG QUIET)
if(TARGET flatbuffers::flatbuffers)
    set(FLATBUFFERS_LIBRARY_TARGET flatbuffers::flatbuffers)
elseif(TARGET flatbuffers::flatbuffers_shared)
    set(FLATBUFFERS_LIBRARY_TARGET flatbuffers::flatbuffers_shared)
endif()
if(FLATBUFFERS_LIBRARY_TARGET)
    get_target_property(FLATBUFFERS_INCLUDE_DIR ${FLATBUFFERS_LIBRARY_TARGET} INTERFACE_INCLUDE_DIRECTORIES)
endif()
if(TARGET flatbuffers::flatc)
    get_target_property(_flatc_imported_release flatbuffers::flatc IMPORTED_LOCATION_RELEASE)
    if(_flatc_imported_release)
        set(FLATC_EXECUTABLE "${_flatc_imported_release}")
    else()
        get_target_property(FLATC_EXECUTABLE flatbuffers::flatc IMPORTED_LOCATION)
    endif()
endif()
find_path(FLATBUFFERS_INCLUDE_DIR NAMES flatbuffers/flatbuffers.h)
if(NOT FLATBUFFERS_LIBRARY_TARGET)
    find_library(FLATBUFFERS_LIBRARY NAMES flatbuffers libflatbuffers)
endif()
find_program(FLATC_EXECUTABLE NAMES flatc)
if(NOT FLATBUFFERS_INCLUDE_DIR OR (NOT FLATBUFFERS_LIBRARY_TARGET AND NOT FLATBUFFERS_LIBRARY) OR NOT FLATC_EXECUTABLE)
    message(FATAL_ERROR "FlatBuffers or flatc was not found.")
endif()

# FlatBuffers schema compilation
set(FBS_SCHEMAS
    ${CMAKE_CURRENT_SOURCE_DIR}/schemas/program.fbs
    ${CMAKE_CURRENT_SOURCE_DIR}/schemas/project.fbs
    ${CMAKE_CURRENT_SOURCE_DIR}/schemas/commit.fbs
    ${CMAKE_CURRENT_SOURCE_DIR}/schemas/changeset.fbs
    ${CMAKE_CURRENT_SOURCE_DIR}/schemas/fks.fbs
)
set(FBS_OUTPUT_DIR ${CMAKE_BINARY_DIR}/schemas)
file(MAKE_DIRECTORY ${FBS_OUTPUT_DIR})

add_custom_command(
    OUTPUT
        ${FBS_OUTPUT_DIR}/program_generated.h
        ${FBS_OUTPUT_DIR}/project_generated.h
        ${FBS_OUTPUT_DIR}/commit_generated.h
        ${FBS_OUTPUT_DIR}/changeset_generated.h
        ${FBS_OUTPUT_DIR}/fks_generated.h
    COMMAND ${FLATC_EXECUTABLE} --cpp -o ${FBS_OUTPUT_DIR}
        ${CMAKE_CURRENT_SOURCE_DIR}/schemas/program.fbs
        ${CMAKE_CURRENT_SOURCE_DIR}/schemas/project.fbs
        ${CMAKE_CURRENT_SOURCE_DIR}/schemas/commit.fbs
        ${CMAKE_CURRENT_SOURCE_DIR}/schemas/changeset.fbs
        ${CMAKE_CURRENT_SOURCE_DIR}/schemas/fks.fbs
    DEPENDS ${FBS_SCHEMAS}
    COMMENT "Compiling FlatBuffers schemas..."
)
add_custom_target(flatbuffers_schemas DEPENDS
    ${FBS_OUTPUT_DIR}/program_generated.h
    ${FBS_OUTPUT_DIR}/project_generated.h
    ${FBS_OUTPUT_DIR}/commit_generated.h
    ${FBS_OUTPUT_DIR}/changeset_generated.h
    ${FBS_OUTPUT_DIR}/fks_generated.h
)

# enigma_engine Library
file(GLOB_RECURSE HEADERS CONFIGURE_DEPENDS "src/include/ghidra/*.h")
file(GLOB_RECURSE SOURCES CONFIGURE_DEPENDS "src/**/*.cpp")
file(GLOB_RECURSE DECOMPILER_SOURCES "src/decompiler/*.hh" "src/decompiler/*.cc")

add_library(decompiler STATIC ${DECOMPILER_SOURCES})
target_include_directories(decompiler PUBLIC ${CMAKE_SOURCE_DIR}/src/decompiler)
target_link_libraries(decompiler PRIVATE ${CAPSTONE_LIBRARY} ZLIB::ZLIB)

list(FILTER SOURCES EXCLUDE REGEX "/gui/")
add_library(enigma_engine ${SOURCES} ${HEADERS})
add_dependencies(enigma_engine flatbuffers_schemas)
# ../api links both into a shared library
set_target_properties(decompiler enigma_engine PROPERTIES POSITION_INDEPENDENT_CODE ON)
# Include directories are attached to the targets that compile against them:
# capstone and flatbuffers headers appear in tool sources that link
# enigma_engine, so those two are PUBLIC; sqlite3 and lmdb stay internal.
target_include_directories(enigma_engine PUBLIC
    ${CMAKE_SOURCE_DIR}/src/include
    ${FBS_OUTPUT_DIR}
    ${CAPSTONE_INCLUDE_DIR}
    ${FLATBUFFERS_INCLUDE_DIR}
)
target_include_directories(enigma_engine PRIVATE
    ${SQLITE3_INCLUDE_DIR}
    ${LMDB_INCLUDE_DIR}
    ${CMAKE_SOURCE_DIR}/src/decompiler
)
set(PLATFORM_SYSTEM_LIBS "")
if(WIN32)
    list(APPEND PLATFORM_SYSTEM_LIBS dbghelp)
endif()
target_link_libraries(enigma_engine PRIVATE ${CAPSTONE_LIBRARY} ${SQLITE3_LIBRARY} ${LMDB_LIBRARY} ${FLATBUFFERS_LIBRARY_TARGET} ${FLATBUFFERS_LIBRARY} decompiler ${PLATFORM_SYSTEM_LIBS} nlohmann_json::nlohmann_json ZLIB::ZLIB)
target_compile_definitions(enigma_engine PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)

function(enigma_apply_warning_policy target_name)
    if(MSVC)
        target_compile_options(${target_name} PRIVATE /wd4100 /wd4250)
    else()
        target_compile_options(${target_name} PRIVATE -Wno-unused-parameter -Wno-overloaded-virtual -Wno-reorder)
    endif()
endfunction()

option(ENABLE_GUI "Build the Qt6 GUI" OFF)

# Qt6 GUI
if(ENABLE_GUI)
    find_package(Qt6 QUIET COMPONENTS Widgets Concurrent Svg)
endif()
if(ENABLE_GUI AND Qt6_FOUND)
    set(CMAKE_AUTOMOC ON)
    file(GLOB_RECURSE GUI_SOURCES CONFIGURE_DEPENDS "src/gui/*.cpp")
    file(GLOB_RECURSE GUI_HEADERS CONFIGURE_DEPENDS "src/gui/*.h")
    add_executable(enigma_gui ${GUI_SOURCES} ${GUI_HEADERS} src/gui/resources.qrc)
    target_include_directories(enigma_gui PRIVATE ${CMAKE_SOURCE_DIR}/src/include)
    set(GUI_PLATFORM_LIBS "")
    if(WIN32)
        list(APPEND GUI_PLATFORM_LIBS bcrypt)
    endif()
    target_link_libraries(enigma_gui PRIVATE enigma_engine Qt6::Widgets Qt6::Concurrent Qt6::Svg ${GUI_PLATFORM_LIBS})
    target_compile_definitions(enigma_gui PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")

    # Add the icons directory as a resource search path
    set_target_properties(enigma_gui PROPERTIES AUTORCC ON)

    enigma_apply_warning_policy(enigma_gui)
    message(STATUS "Qt6 GUI enabled: enigma_gui")
else()
    message(STATUS "Qt6 not found ÔÇö GUI target disabled")
endif()

enable_testing()

add_executable(enigma_test_typeref tests/test_typeref.cpp)
target_link_libraries(enigma_test_typeref PRIVATE decompiler)
enigma_apply_warning_policy(enigma_test_typeref)
foreach(case IN ITEMS forward explicit_id split_id unfinished nonstruct after_typegrp)
    add_test(NAME typeref_${case} COMMAND enigma_test_typeref ${case}
        "${CMAKE_CURRENT_SOURCE_DIR}/tests" "${ENIGMA_SLEIGH_DIR}/x86")
endforeach()

add_executable(enigma_test_compile tests/test_compile.cpp)
target_link_libraries(enigma_test_compile PRIVATE enigma_engine)
target_compile_definitions(enigma_test_compile PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_compile)
add_test(NAME enigma_test_compile COMMAND enigma_test_compile)

add_executable(enigma_test_decompiler tests/test_decompiler.cpp)
target_link_libraries(enigma_test_decompiler PRIVATE enigma_engine)
target_compile_definitions(enigma_test_decompiler PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_decompiler)
add_test(NAME enigma_test_decompiler COMMAND enigma_test_decompiler)

add_executable(enigma_test_decomp_interface tests/test_decomp_interface.cpp)
target_link_libraries(enigma_test_decomp_interface PRIVATE enigma_engine)
target_include_directories(enigma_test_decomp_interface PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_test_decomp_interface PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_test_decomp_interface flatbuffers_schemas)
enigma_apply_warning_policy(enigma_test_decomp_interface)
add_test(NAME enigma_test_decomp_interface COMMAND enigma_test_decomp_interface)

add_executable(enigma_test_ghidra_text tests/test_ghidra_text.cpp)
target_link_libraries(enigma_test_ghidra_text PRIVATE enigma_engine)
target_include_directories(enigma_test_ghidra_text SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_test_ghidra_text PRIVATE ENIGMA_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
enigma_apply_warning_policy(enigma_test_ghidra_text)
add_test(NAME enigma_test_ghidra_text COMMAND enigma_test_ghidra_text)

add_executable(enigma_test_worse_regressions tests/test_worse_regressions.cpp)
target_link_libraries(enigma_test_worse_regressions PRIVATE enigma_engine)
target_compile_definitions(enigma_test_worse_regressions PRIVATE
    ENIGMA_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus" ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_worse_regressions)
add_test(NAME enigma_test_worse_regressions COMMAND enigma_test_worse_regressions)

add_executable(enigma_test_holdout_regressions tests/test_holdout_regressions.cpp)
target_link_libraries(enigma_test_holdout_regressions PRIVATE enigma_engine)
target_compile_definitions(enigma_test_holdout_regressions PRIVATE
    ENIGMA_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus" ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_holdout_regressions)
add_test(NAME enigma_test_holdout_regressions COMMAND enigma_test_holdout_regressions)

add_executable(enigma_test_decompile_analysis tests/test_decompile_analysis.cpp)
target_link_libraries(enigma_test_decompile_analysis PRIVATE enigma_engine)
target_compile_definitions(enigma_test_decompile_analysis PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
enigma_apply_warning_policy(enigma_test_decompile_analysis)
add_test(NAME enigma_test_decompile_analysis COMMAND enigma_test_decompile_analysis)

add_executable(enigma_test_main_recognition tests/test_main_recognition.cpp)
target_link_libraries(enigma_test_main_recognition PRIVATE enigma_engine)
target_compile_definitions(enigma_test_main_recognition PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
enigma_apply_warning_policy(enigma_test_main_recognition)
add_test(NAME enigma_test_main_recognition COMMAND enigma_test_main_recognition)

add_executable(enigma_test_pdb_disabled tests/test_pdb_disabled.cpp)
target_link_libraries(enigma_test_pdb_disabled PRIVATE enigma_engine)
target_compile_definitions(enigma_test_pdb_disabled PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
enigma_apply_warning_policy(enigma_test_pdb_disabled)
add_test(NAME enigma_test_pdb_disabled COMMAND enigma_test_pdb_disabled)

find_package(Threads REQUIRED)
add_executable(enigma_test_translator_lifetime tests/test_translator_lifetime.cpp)
target_link_libraries(enigma_test_translator_lifetime PRIVATE enigma_engine Threads::Threads)
target_include_directories(enigma_test_translator_lifetime SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_test_translator_lifetime PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
enigma_apply_warning_policy(enigma_test_translator_lifetime)
add_test(NAME enigma_test_translator_lifetime COMMAND enigma_test_translator_lifetime)

add_executable(enigma_test_program_target tests/test_program_target.cpp)
target_link_libraries(enigma_test_program_target PRIVATE enigma_engine)
target_compile_definitions(enigma_test_program_target PRIVATE ENIGMA_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus")
enigma_apply_warning_policy(enigma_test_program_target)
add_test(NAME enigma_test_program_target COMMAND enigma_test_program_target)

add_executable(enigma_test_program_language tests/test_program_language.cpp)
target_link_libraries(enigma_test_program_language PRIVATE enigma_engine)
target_compile_definitions(enigma_test_program_language PRIVATE ENIGMA_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus")
enigma_apply_warning_policy(enigma_test_program_language)
add_test(NAME enigma_test_program_language COMMAND enigma_test_program_language)

add_executable(enigma_test_address_set_copy tests/test_address_set_copy.cpp)
target_link_libraries(enigma_test_address_set_copy PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_address_set_copy)
add_test(NAME enigma_test_address_set_copy COMMAND enigma_test_address_set_copy)

add_executable(enigma_test_memory_getblock tests/test_memory_getblock.cpp)
target_link_libraries(enigma_test_memory_getblock PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_memory_getblock)
add_test(NAME enigma_test_memory_getblock COMMAND enigma_test_memory_getblock)

add_executable(enigma_test_snapshot_imports tests/test_snapshot_imports.cpp)
target_link_libraries(enigma_test_snapshot_imports PRIVATE enigma_engine)
target_compile_definitions(enigma_test_snapshot_imports PRIVATE ENIGMA_CORPUS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus")
enigma_apply_warning_policy(enigma_test_snapshot_imports)
add_test(NAME enigma_test_snapshot_imports COMMAND enigma_test_snapshot_imports)

add_executable(enigma_test_pe_imports tests/test_pe_imports.cpp)
target_link_libraries(enigma_test_pe_imports PRIVATE enigma_engine)
target_compile_definitions(enigma_test_pe_imports PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_PE_TEST="${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/pe_test.bin")
enigma_apply_warning_policy(enigma_test_pe_imports)
add_test(NAME enigma_test_pe_imports COMMAND enigma_test_pe_imports $<TARGET_FILE:enigma_decompile_full>)

# enigma_decompile_full must not depend on what new memory happens to hold
if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    add_library(enigma_dirty_new SHARED tests/dirty_new.cpp)
    add_test(NAME enigma_test_dirty_heap COMMAND enigma_decompile_full ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/sysv/ints.elf)
    set_tests_properties(enigma_test_dirty_heap PROPERTIES ENVIRONMENT "LD_PRELOAD=$<TARGET_FILE:enigma_dirty_new>")
endif()

add_executable(enigma_test_clib_archive tests/test_clib_archive.cpp)
target_link_libraries(enigma_test_clib_archive PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_clib_archive)
add_test(NAME enigma_test_clib_archive COMMAND enigma_test_clib_archive)
add_executable(enigma_test_demangled_name tests/test_demangled_name.cpp)
target_link_libraries(enigma_test_demangled_name PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_demangled_name)
add_test(NAME enigma_test_demangled_name COMMAND enigma_test_demangled_name)
if(CMAKE_SYSTEM_NAME STREQUAL "Linux") # malloc_usable_size
    add_executable(enigma_test_freed_memory tests/test_freed_memory.cpp)
    target_link_libraries(enigma_test_freed_memory PRIVATE enigma_engine ${CAPSTONE_LIBRARY})
    enigma_apply_warning_policy(enigma_test_freed_memory)
    add_test(NAME enigma_test_freed_memory COMMAND enigma_test_freed_memory ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/onefunc.elf)
endif()

# Flow into absent memory, through DecompInterface and enigma_decompile_full
add_executable(enigma_test_unmapped_flow tests/test_unmapped_flow.cpp)
target_link_libraries(enigma_test_unmapped_flow PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_unmapped_flow)
file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/unmapped_flow)
add_test(NAME enigma_test_unmapped_flow COMMAND enigma_test_unmapped_flow
    $<TARGET_FILE:enigma_decompile_full> ${CMAKE_CURRENT_BINARY_DIR}/unmapped_flow ${CMAKE_CURRENT_SOURCE_DIR}/tests/data)

add_executable(enigma_test_symbol_table tests/test_symbol_table.cpp)
target_link_libraries(enigma_test_symbol_table PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_test_symbol_table)
add_test(NAME enigma_test_symbol_table COMMAND enigma_test_symbol_table)

# The files in which UBSan found undefined behaviour on the ELF path compiled again, with a trap on it
if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_executable(enigma_test_elf_ub tests/test_elf_ub.cpp src/address/Address.cpp
        src/address/AddressRangeImpl.cpp src/address/AddressSet.cpp src/core/BinaryLoader.cpp
        src/core/EmbeddedMediaAnalyzer.cpp src/core/FragmentMergeAnalyzer.cpp src/core/FunctionStartAnalyzer.cpp
        src/core/Memory.cpp src/decompiler/coreaction.cc src/decompiler/double.cc src/decompiler/op.cc
        src/decompiler/pcodecompile.cc src/decompiler/pcodeparse.cc src/decompiler/prettyprint.cc
        src/decompiler/semantics.cc src/decompiler/slghpatexpress.cc src/decompiler/subflow.cc
        src/decompiler/varmap.cc)
    # No vptr check: it needs the runtime library.
    target_compile_options(enigma_test_elf_ub PRIVATE
        -fsanitize=undefined -fno-sanitize=vptr -fsanitize-undefined-trap-on-error)
    target_include_directories(enigma_test_elf_ub PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src/decompiler)
    target_link_libraries(enigma_test_elf_ub PRIVATE enigma_engine)
    # Mutated files in which e_shstrndx * e_shentsize does not fit into an int
    file(GLOB elf_overflows ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/loader/overflow/*.elf)
    add_test(NAME enigma_test_elf_ub COMMAND enigma_test_elf_ub ${elf_overflows} --decompile
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/onefunc.elf 402000
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/i386.elf 804b000
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/aarch64_fib.elf 2101ac
        # Registers wider than the 64-bit masks of the decompiler
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/wide_shifts.elf 401000
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/wide_shifts.elf 402000
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/wide_shifts.elf 403000
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/data/wide_shifts.elf 404000)
endif()

# The Mach-O, COFF and firmware loaders on malformed files, with the same traps
if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    add_executable(enigma_test_loader_bounds tests/test_loader_bounds.cpp src/core/BinaryLoader.cpp
        src/core/MachoFunctionStartsAnalyzer.cpp)
    target_compile_options(enigma_test_loader_bounds PRIVATE
        -fsanitize=alignment,shift,signed-integer-overflow -fsanitize-undefined-trap-on-error)
    target_link_libraries(enigma_test_loader_bounds PRIVATE enigma_engine)
    add_test(NAME enigma_test_loader_bounds COMMAND enigma_test_loader_bounds)
endif()

add_executable(enigma_test_loader tests/test_loader.cpp)
target_link_libraries(enigma_test_loader PRIVATE enigma_engine)
target_compile_definitions(enigma_test_loader PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_loader)
add_test(NAME enigma_test_loader COMMAND enigma_test_loader)

add_executable(enigma_test_gnu_build_attributes tests/test_gnu_build_attributes.cpp)
target_link_libraries(enigma_test_gnu_build_attributes PRIVATE enigma_engine)
target_compile_definitions(enigma_test_gnu_build_attributes PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_gnu_build_attributes)
add_test(NAME enigma_test_gnu_build_attributes COMMAND enigma_test_gnu_build_attributes)

add_executable(enigma_test_elf_compiler_detect tests/test_elf_compiler_detect.cpp)
target_link_libraries(enigma_test_elf_compiler_detect PRIVATE enigma_engine)
target_compile_definitions(enigma_test_elf_compiler_detect PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_elf_compiler_detect)
add_test(NAME enigma_test_elf_compiler_detect COMMAND enigma_test_elf_compiler_detect)

add_executable(enigma_test_macho_loader tests/test_macho_loader.cpp)
target_link_libraries(enigma_test_macho_loader PRIVATE enigma_engine)
target_compile_definitions(enigma_test_macho_loader PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_test(NAME enigma_test_macho_loader COMMAND enigma_test_macho_loader)

add_executable(enigma_test_mips16_context tests/test_mips16_context.cpp)
target_link_libraries(enigma_test_mips16_context PRIVATE enigma_engine)
target_compile_definitions(enigma_test_mips16_context PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_mips16_context)
add_test(NAME enigma_test_mips16_context COMMAND enigma_test_mips16_context)

add_executable(enigma_test_elf_dyn_overlap tests/test_elf_dyn_overlap.cpp)
target_link_libraries(enigma_test_elf_dyn_overlap PRIVATE enigma_engine)
target_compile_definitions(enigma_test_elf_dyn_overlap PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_elf_dyn_overlap)
add_test(NAME enigma_test_elf_dyn_overlap COMMAND enigma_test_elf_dyn_overlap)

add_executable(enigma_test_headless_suite tests/test_headless_suite.cpp)
target_link_libraries(enigma_test_headless_suite PRIVATE enigma_engine)
target_compile_definitions(enigma_test_headless_suite PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_headless_suite)
add_test(NAME enigma_test_headless_suite COMMAND enigma_test_headless_suite)

add_executable(enigma_test_stress tests/test_decompiler_stress.cpp)
target_link_libraries(enigma_test_stress PRIVATE enigma_engine)
target_include_directories(enigma_test_stress SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_test_stress PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_stress)
add_test(NAME enigma_test_stress COMMAND enigma_test_stress)

add_executable(enigma_test_pipeline tests/test_pipeline.cpp)
target_link_libraries(enigma_test_pipeline PRIVATE enigma_engine)
target_compile_definitions(enigma_test_pipeline PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_pipeline)
add_test(NAME enigma_test_pipeline COMMAND enigma_test_pipeline)

add_executable(enigma_test_disasm_cfg tests/test_disasm_cfg.cpp)
target_link_libraries(enigma_test_disasm_cfg PRIVATE enigma_engine)
target_compile_definitions(enigma_test_disasm_cfg PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_disasm_cfg)
add_test(NAME enigma_test_disasm_cfg COMMAND enigma_test_disasm_cfg)

add_executable(enigma_test_function_graph tests/test_function_graph.cpp)
target_link_libraries(enigma_test_function_graph PRIVATE enigma_engine)
target_compile_definitions(enigma_test_function_graph PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_function_graph)
add_test(NAME enigma_test_function_graph COMMAND enigma_test_function_graph)

add_executable(enigma_test_pipeline_comprehensive tests/test_pipeline_comprehensive.cpp)
  target_link_libraries(enigma_test_pipeline_comprehensive PRIVATE enigma_engine)
  target_compile_definitions(enigma_test_pipeline_comprehensive PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
  enigma_apply_warning_policy(enigma_test_pipeline_comprehensive)
  add_test(NAME enigma_test_pipeline_comprehensive COMMAND enigma_test_pipeline_comprehensive)

  add_executable(enigma_test_aarch64_pipeline tests/test_aarch64_pipeline.cpp)
  target_link_libraries(enigma_test_aarch64_pipeline PRIVATE enigma_engine)
  target_compile_definitions(enigma_test_aarch64_pipeline PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
  enigma_apply_warning_policy(enigma_test_aarch64_pipeline)
  add_test(NAME enigma_test_aarch64_pipeline COMMAND enigma_test_aarch64_pipeline)

add_executable(enigma_test_patching_features tests/test_patching_features.cpp)
target_link_libraries(enigma_test_patching_features PRIVATE enigma_engine)
target_compile_definitions(enigma_test_patching_features PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_patching_features)
add_test(NAME enigma_test_patching_features COMMAND enigma_test_patching_features)

foreach(test_name enigma_test_block_struct enigma_test_lang_classes enigma_test_batch_e enigma_test_batch_f enigma_test_batch_g enigma_test_batch_h enigma_test_batch_i enigma_test_batch_j enigma_test_batch_k enigma_test_batch_l enigma_test_batch_n enigma_test_batch_o enigma_test_batch_p enigma_test_batch_q enigma_test_batch_r enigma_test_batch_s enigma_test_batch_t enigma_test_analyzer_integration enigma_test_batch_u enigma_test_batch_v enigma_test_batch_w enigma_test_batch_x enigma_test_batch_y enigma_test_batch_z enigma_test_batch_aa enigma_test_batch_ab enigma_test_function_boundaries enigma_test_pe_loader enigma_test_elf_pltgot enigma_test_elf_image_base enigma_test_coff_loader enigma_test_datatype_merger enigma_test_golang_pipeline enigma_test_rust_strings_backend enigma_test_firmware_loader enigma_test_objc_backend enigma_test_swift_backend)
    string(REPLACE "enigma_" "" file_base ${test_name})
    add_executable(${test_name} tests/${file_base}.cpp)
    target_link_libraries(${test_name} PRIVATE enigma_engine)
    target_compile_definitions(${test_name} PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    enigma_apply_warning_policy(${test_name})
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

# Offscreen Qt smoke test for the G-batch GUI widgets (no display needed;
# the test itself forces QT_QPA_PLATFORM=offscreen). Widget sources are
# compiled into this target so AUTOMOC covers their Q_OBJECT headers.
if(ENABLE_GUI AND Qt6_FOUND)
    add_executable(enigma_test_gui_smoke tests/test_gui_smoke.cpp
        src/gui/FunctionExplorer.cpp src/gui/DyldCacheBrowserDialog.cpp)
    target_include_directories(enigma_test_gui_smoke PRIVATE
        ${CMAKE_SOURCE_DIR}/src/gui ${CMAKE_SOURCE_DIR}/src/include)
    target_link_libraries(enigma_test_gui_smoke PRIVATE enigma_engine Qt6::Widgets)
    target_compile_definitions(enigma_test_gui_smoke PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
    enigma_apply_warning_policy(enigma_test_gui_smoke)
    add_test(NAME enigma_test_gui_smoke COMMAND enigma_test_gui_smoke)

    # The whole main window; main.cpp only adds the entry point and crash handlers
    set(GUI_WINDOW_SOURCES ${GUI_SOURCES})
    list(FILTER GUI_WINDOW_SOURCES EXCLUDE REGEX "/main\\.cpp$")
    add_executable(enigma_test_gui_open_program tests/test_gui_open_program.cpp
        ${GUI_WINDOW_SOURCES} ${GUI_HEADERS} src/gui/resources.qrc)
    set_target_properties(enigma_test_gui_open_program PROPERTIES AUTORCC ON)
    target_include_directories(enigma_test_gui_open_program PRIVATE
        ${CMAKE_SOURCE_DIR}/src/gui ${CMAKE_SOURCE_DIR}/src/include)
    target_link_libraries(enigma_test_gui_open_program PRIVATE
        enigma_engine Qt6::Widgets Qt6::Concurrent Qt6::Svg ${GUI_PLATFORM_LIBS})
    target_compile_definitions(enigma_test_gui_open_program PRIVATE
        ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_TESTS_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests")
    if(UNIX AND NOT APPLE)  # GNU ld, gold, lld and mold know --wrap
        target_compile_definitions(enigma_test_gui_open_program PRIVATE ENIGMA_WRAP_OPEN_PROGRAM)
        target_link_options(enigma_test_gui_open_program PRIVATE
            "LINKER:--wrap=_ZN6ghidra15DecompInterface11openProgramEPNS_7ProgramEb"
            "LINKER:--wrap=_ZN6ghidra7storage15WorkingSnapshot4saveERKNS_9ProgramDBERKNSt7__cxx1112basic_stringIcSt11char_traitsIcESaIcEEE")
    endif()
    enigma_apply_warning_policy(enigma_test_gui_open_program)
    add_test(NAME enigma_test_gui_open_program COMMAND enigma_test_gui_open_program)
endif()

# The markup DecompInterface produces, read by the GUI's decompiler view. The test
# needs Qt Widgets only, so it does not depend on the modules enigma_gui needs.
if(ENABLE_GUI)
    find_package(Qt6Widgets QUIET)
endif()
if(ENABLE_GUI AND Qt6Widgets_FOUND)
    add_executable(enigma_test_decompiler_view tests/test_decompiler_view.cpp
        src/gui/DecompilerView.cpp src/gui/FieldView.cpp
        src/gui/EditorTheme.cpp src/gui/SelectionManager.cpp)
    set_target_properties(enigma_test_decompiler_view PROPERTIES AUTOMOC ON)
    target_include_directories(enigma_test_decompiler_view PRIVATE ${CMAKE_SOURCE_DIR}/src/gui)
    target_link_libraries(enigma_test_decompiler_view PRIVATE enigma_engine Qt6::Widgets)
    target_compile_definitions(enigma_test_decompiler_view PRIVATE
        ENIGMA_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
    enigma_apply_warning_policy(enigma_test_decompiler_view)
    add_test(NAME enigma_test_decompiler_view COMMAND enigma_test_decompiler_view)
endif()

add_executable(enigma_test_apply_known_signature tests/test_apply_known_signature.cpp)
target_link_libraries(enigma_test_apply_known_signature PRIVATE enigma_engine)
target_compile_definitions(enigma_test_apply_known_signature PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_apply_known_signature)
add_test(NAME enigma_test_apply_known_signature COMMAND enigma_test_apply_known_signature)

foreach(test_name enigma_test_signature_persistence enigma_test_repository_reload enigma_test_type_roundtrip enigma_test_gap_verification enigma_test_gzf_fidelity enigma_test_pdb_parser enigma_test_storage_p1 enigma_test_storage_p2 enigma_test_storage_p3 enigma_test_storage_p4 enigma_test_storage_p5)
    string(REPLACE "enigma_" "" file_base ${test_name})
    if(test_name MATCHES "enigma_test_storage_p[1-5]")
        string(REPLACE "p" "phase" file_base ${file_base})
    endif()
    add_executable(${test_name} tests/${file_base}.cpp)
    target_link_libraries(${test_name} PRIVATE enigma_engine)
    target_include_directories(${test_name} PRIVATE ${FBS_OUTPUT_DIR})
    target_compile_definitions(${test_name} PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
    add_dependencies(${test_name} flatbuffers_schemas)
    enigma_apply_warning_policy(${test_name})
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

# ==> Gzf/.gbf import reader (P2: GzfImportPlugin core)
add_executable(enigma_gzf_inspect tools/enigma_gzf_inspect.cpp)
target_link_libraries(enigma_gzf_inspect PRIVATE enigma_engine)
target_include_directories(enigma_gzf_inspect PRIVATE ${CMAKE_SOURCE_DIR}/src/import ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_gzf_inspect PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_gzf_inspect flatbuffers_schemas)
enigma_apply_warning_policy(enigma_gzf_inspect)

add_executable(enigma_gzf_probe tools/enigma_gzf_probe.cpp)
target_link_libraries(enigma_gzf_probe PRIVATE enigma_engine)
target_include_directories(enigma_gzf_probe PRIVATE ${CMAKE_SOURCE_DIR}/src/import ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_gzf_probe PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_gzf_probe flatbuffers_schemas)
enigma_apply_warning_policy(enigma_gzf_probe)

add_executable(enigma_test_gbf_reader tests/test_gbf_reader.cpp)
target_link_libraries(enigma_test_gbf_reader PRIVATE enigma_engine)
target_include_directories(enigma_test_gbf_reader PRIVATE ${CMAKE_SOURCE_DIR}/src/import)
enigma_apply_warning_policy(enigma_test_gbf_reader)
add_test(NAME enigma_test_gbf_reader COMMAND enigma_test_gbf_reader)

add_executable(enigma_test_gzf_import tests/test_gzf_import.cpp)
target_link_libraries(enigma_test_gzf_import PRIVATE enigma_engine)
target_include_directories(enigma_test_gzf_import PRIVATE ${CMAKE_SOURCE_DIR}/src/import)
enigma_apply_warning_policy(enigma_test_gzf_import)
add_test(NAME enigma_test_gzf_import COMMAND enigma_test_gzf_import)

add_executable(enigma_test_gzf_equates tests/test_gzf_equates.cpp)
target_link_libraries(enigma_test_gzf_equates PRIVATE enigma_engine)
target_include_directories(enigma_test_gzf_equates PRIVATE ${CMAKE_SOURCE_DIR}/src/import)
enigma_apply_warning_policy(enigma_test_gzf_equates)
add_test(NAME enigma_test_gzf_equates COMMAND enigma_test_gzf_equates)

add_executable(enigma_test_gzf_function_tags tests/test_gzf_function_tags.cpp)
target_link_libraries(enigma_test_gzf_function_tags PRIVATE enigma_engine)
target_include_directories(enigma_test_gzf_function_tags PRIVATE ${CMAKE_SOURCE_DIR}/src/import)
enigma_apply_warning_policy(enigma_test_gzf_function_tags)
add_test(NAME enigma_test_gzf_function_tags COMMAND enigma_test_gzf_function_tags)

add_executable(enigma_test_gzf_rebase tests/test_gzf_rebase.cpp)
target_link_libraries(enigma_test_gzf_rebase PRIVATE enigma_engine)
target_include_directories(enigma_test_gzf_rebase PRIVATE ${CMAKE_SOURCE_DIR}/src/import ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_test_gzf_rebase PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_test_gzf_rebase flatbuffers_schemas)
enigma_apply_warning_policy(enigma_test_gzf_rebase)
add_test(NAME enigma_test_gzf_rebase COMMAND enigma_test_gzf_rebase)

add_executable(enigma_decompile tools/enigma_decompile.cpp)
target_link_libraries(enigma_decompile PRIVATE enigma_engine)
target_compile_definitions(enigma_decompile PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_decompile)

add_executable(enigma_decompile_full tools/enigma_decompile_full.cpp)
target_link_libraries(enigma_decompile_full PRIVATE enigma_engine)
target_include_directories(enigma_decompile_full SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_decompile_full PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_decompile_full)

add_executable(enigma_binary_audit tools/enigma_binary_audit.cpp)
target_link_libraries(enigma_binary_audit PRIVATE enigma_engine)
target_include_directories(enigma_binary_audit SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_binary_audit PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_binary_audit)

add_executable(enigma_patch_cli tools/enigma_patch_cli.cpp)
target_link_libraries(enigma_patch_cli PRIVATE enigma_engine)
target_include_directories(enigma_patch_cli SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_patch_cli PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_patch_cli)

add_executable(enigma_pipeline_audit tools/enigma_pipeline_audit.cpp)
target_link_libraries(enigma_pipeline_audit PRIVATE enigma_engine)
target_include_directories(enigma_pipeline_audit SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_pipeline_audit PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_pipeline_audit)

add_executable(enigma_model_dump tools/facts/enigma_model_dump.cpp)
target_link_libraries(enigma_model_dump PRIVATE enigma_engine)
target_compile_definitions(enigma_model_dump PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")

add_executable(enigma_dump_functions tools/enigma_dump_functions.cpp)
target_link_libraries(enigma_dump_functions PRIVATE enigma_engine)
target_include_directories(enigma_dump_functions SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_dump_functions PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_dump_functions)

add_executable(enigma_dump_loader tools/enigma_dump_loader.cpp)
target_link_libraries(enigma_dump_loader PRIVATE enigma_engine)
enigma_apply_warning_policy(enigma_dump_loader)

add_executable(enigma_dump_listing tools/enigma_dump_listing.cpp)
target_link_libraries(enigma_dump_listing PRIVATE enigma_engine)
target_include_directories(enigma_dump_listing SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_dump_listing PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_dump_listing)

add_executable(enigma_dump_decompile tools/enigma_dump_decompile.cpp)
target_link_libraries(enigma_dump_decompile PRIVATE enigma_engine)
target_include_directories(enigma_dump_decompile SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_dump_decompile PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_dump_decompile)

add_executable(enigma_naming_audit tools/enigma_naming_audit.cpp)
target_link_libraries(enigma_naming_audit PRIVATE enigma_engine)
target_include_directories(enigma_naming_audit SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_naming_audit PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_naming_audit)

# ÔöÇÔöÇ FKS (Function Knowledge System) tools ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
add_executable(enigma_fks_ingest tools/enigma_fks_ingest.cpp)
target_link_libraries(enigma_fks_ingest PRIVATE enigma_engine)
target_include_directories(enigma_fks_ingest SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_definitions(enigma_fks_ingest PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)
add_dependencies(enigma_fks_ingest flatbuffers_schemas)
enigma_apply_warning_policy(enigma_fks_ingest)

add_executable(enigma_fks_build_index tools/enigma_fks_build_index.cpp)
target_link_libraries(enigma_fks_build_index PRIVATE enigma_engine)
target_compile_definitions(enigma_fks_build_index PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)
add_dependencies(enigma_fks_build_index flatbuffers_schemas)
enigma_apply_warning_policy(enigma_fks_build_index)

add_executable(enigma_fks_export_hashes tools/enigma_fks_export_hashes.cpp)
target_link_libraries(enigma_fks_export_hashes PRIVATE enigma_engine)
target_compile_definitions(enigma_fks_export_hashes PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)
add_dependencies(enigma_fks_export_hashes flatbuffers_schemas)
enigma_apply_warning_policy(enigma_fks_export_hashes)

add_executable(enigma_fingerprint_audit tools/enigma_fingerprint_audit.cpp)
target_link_libraries(enigma_fingerprint_audit PRIVATE enigma_engine)
target_compile_definitions(enigma_fingerprint_audit PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)
add_dependencies(enigma_fingerprint_audit flatbuffers_schemas)
enigma_apply_warning_policy(enigma_fingerprint_audit)

add_executable(enigma_fks_ingest_from_ghidra tools/enigma_fks_ingest_from_ghidra.cpp)
target_link_libraries(enigma_fks_ingest_from_ghidra PRIVATE enigma_engine nlohmann_json::nlohmann_json)
target_compile_definitions(enigma_fks_ingest_from_ghidra PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}"
    ENIGMA_FKS_DIR="${CMAKE_INSTALL_PREFIX}/fid"
)
add_dependencies(enigma_fks_ingest_from_ghidra flatbuffers_schemas)
enigma_apply_warning_policy(enigma_fks_ingest_from_ghidra)

add_executable(enigma_survey_fkslibs tools/survey_fkslibs.cpp)
target_link_libraries(enigma_survey_fkslibs PRIVATE enigma_engine)
target_include_directories(enigma_survey_fkslibs PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_survey_fkslibs PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_survey_fkslibs flatbuffers_schemas)
enigma_apply_warning_policy(enigma_survey_fkslibs)

add_executable(enigma_survey_v3 tools/survey_v3_status.cpp)
target_link_libraries(enigma_survey_v3 PRIVATE enigma_engine)
target_include_directories(enigma_survey_v3 PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_survey_v3 PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_survey_v3 flatbuffers_schemas)
enigma_apply_warning_policy(enigma_survey_v3)

add_executable(enigma_find_no_relations tools/find_no_relations.cpp)
target_link_libraries(enigma_find_no_relations PRIVATE enigma_engine)
target_include_directories(enigma_find_no_relations PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_find_no_relations PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_find_no_relations flatbuffers_schemas)
enigma_apply_warning_policy(enigma_find_no_relations)

add_executable(enigma_final_survey tools/final_survey.cpp)
target_link_libraries(enigma_final_survey PRIVATE enigma_engine)
target_compile_definitions(enigma_final_survey PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_final_survey)

add_executable(enigma_list_ghidra_status tools/list_ghidra_status.cpp)
target_link_libraries(enigma_list_ghidra_status PRIVATE enigma_engine)
target_compile_definitions(enigma_list_ghidra_status PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_list_ghidra_status)

add_executable(enigma_evaluate_graph tools/evaluate_graph_matching.cpp)
target_link_libraries(enigma_evaluate_graph PRIVATE enigma_engine)
target_include_directories(enigma_evaluate_graph PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_evaluate_graph PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_evaluate_graph flatbuffers_schemas)
enigma_apply_warning_policy(enigma_evaluate_graph)

add_executable(enigma_evaluate_id_rate tools/evaluate_id_rate_from_fkslib.cpp)
target_link_libraries(enigma_evaluate_id_rate PRIVATE enigma_engine)
target_include_directories(enigma_evaluate_id_rate PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_evaluate_id_rate PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_evaluate_id_rate flatbuffers_schemas)
enigma_apply_warning_policy(enigma_evaluate_id_rate)

add_executable(enigma_evaluate_cross tools/evaluate_cross_library.cpp)
target_link_libraries(enigma_evaluate_cross PRIVATE enigma_engine)
target_include_directories(enigma_evaluate_cross PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_evaluate_cross PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_evaluate_cross flatbuffers_schemas)
enigma_apply_warning_policy(enigma_evaluate_cross)

# ÔöÇÔöÇ FKS tests ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
foreach(test_name enigma_test_fks_fingerprint enigma_test_fks_library enigma_test_fks_index)
    string(REPLACE "enigma_" "" file_base ${test_name})
    add_executable(${test_name} tests/${file_base}.cpp)
    target_link_libraries(${test_name} PRIVATE enigma_engine)
    target_include_directories(${test_name} PRIVATE ${FBS_OUTPUT_DIR})
    target_compile_definitions(${test_name} PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
    add_dependencies(${test_name} flatbuffers_schemas)
    enigma_apply_warning_policy(${test_name})
    add_test(NAME ${test_name} COMMAND ${test_name})
endforeach()

# ÔöÇÔöÇ Assembler / Patching unit tests ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
add_executable(enigma_test_assembler_patching tests/test_assembler_patching.cpp)
target_link_libraries(enigma_test_assembler_patching PRIVATE enigma_engine)
target_compile_definitions(enigma_test_assembler_patching PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
enigma_apply_warning_policy(enigma_test_assembler_patching)
add_test(NAME enigma_test_assembler_patching COMMAND enigma_test_assembler_patching)

# Python runs three regression tests; nothing that is built needs it.
find_package(Python3 COMPONENTS Interpreter)
if(Python3_FOUND)
    add_test(NAME enigma_test_sysv_prototypes COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_sysv_prototypes.py $<TARGET_FILE:enigma_decompile_full>)
    # Strings behind and in printable runs of 300,000 bytes; a quadratic search runs into the timeout
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/strings)
    add_test(NAME enigma_test_strings COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_strings.py
        $<TARGET_FILE:enigma_model_dump> ${CMAKE_CURRENT_BINARY_DIR}/strings)
    set_tests_properties(enigma_test_strings PROPERTIES TIMEOUT 60)
    # The records of imported functions in the model, against dumps of Ghidra's model of small ELFs
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/model_imports)
    add_test(NAME enigma_test_model_imports COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_model_imports.py
        $<TARGET_FILE:enigma_model_dump> ${CMAKE_CURRENT_BINARY_DIR}/model_imports)
    set_tests_properties(enigma_test_model_imports PROPERTIES TIMEOUT 60)
    # The demangled name and calling convention of defined C++ functions, against Ghidra's dump
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/model_demangle)
    add_test(NAME enigma_test_model_demangle COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_model_demangle.py
        $<TARGET_FILE:enigma_model_dump> ${CMAKE_CURRENT_BINARY_DIR}/model_demangle)
    set_tests_properties(enigma_test_model_demangle PROPERTIES TIMEOUT 60)
    # Two concurrent model dumps of the same ELF must be identical
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/model_determinism)
    add_test(NAME enigma_test_model_determinism COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_model_determinism.py
        $<TARGET_FILE:enigma_model_dump> ${CMAKE_CURRENT_BINARY_DIR}/model_determinism)
    set_tests_properties(enigma_test_model_determinism PROPERTIES TIMEOUT 60)
    # Known Function Signatures types on a one-byte-function ELF, against Ghidra's dump
    file(MAKE_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}/model_signatures)
    add_test(NAME enigma_test_model_signatures COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_model_signatures.py
        $<TARGET_FILE:enigma_model_dump> ${CMAKE_CURRENT_BINARY_DIR}/model_signatures)
    set_tests_properties(enigma_test_model_signatures PROPERTIES TIMEOUT 60)
    add_test(NAME enigma_test_model_imports_negative COMMAND Python3::Interpreter
        ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_model_imports.py --self-test)
    add_test(NAME enigma_test_cli_regression COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_cli_regression.py)
    add_test(NAME enigma_test_corpus_regression COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_corpus_regression.py)
    add_test(NAME enigma_test_determinism_regression COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_determinism_regression.py)
    # What the ELF loader gives to a program, against dumps of Ghidra's loader
    foreach(field undefined segment_bytes permissions function_names entry_functions
            relocations initialized words slot_labels
            untyped_symbols header_permissions binding single_labels)
        add_test(NAME enigma_test_loader_${field} COMMAND Python3::Interpreter
            ${CMAKE_CURRENT_SOURCE_DIR}/tests/test_loader_fields.py $<TARGET_FILE:enigma_dump_loader> ${field})
    endforeach()
else()
    message(STATUS "Python3 not found: the Python regression tests are not registered")
endif()

# ÔöÇÔöÇ FKS index rebuild tool ÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇÔöÇ
add_executable(enigma_rebuild_fks_index tools/rebuild_fks_index.cpp)
target_link_libraries(enigma_rebuild_fks_index PRIVATE enigma_engine)
target_include_directories(enigma_rebuild_fks_index PRIVATE ${FBS_OUTPUT_DIR})
target_compile_definitions(enigma_rebuild_fks_index PRIVATE ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}")
add_dependencies(enigma_rebuild_fks_index flatbuffers_schemas)
enigma_apply_warning_policy(enigma_rebuild_fks_index)

# --- Linux host portability for tests that assume Windows artifacts ---------
# Several self-loading tests expect their own executable to be a PE, and the
# PLT/GOT test expects section-header-stripped corpus copies under
# test_binaries/. Both are produced by the Windows toolchain/corpus setup.
set(ENIGMA_TEST_PE "" CACHE FILEPATH "PE binary used by self-loading tests on non-Windows hosts")
set_tests_properties(
    enigma_test_decompiler enigma_test_loader enigma_test_headless_suite
    enigma_test_analyzer_integration enigma_test_decomp_interface
    PROPERTIES SKIP_RETURN_CODE 77)
set(_enigma_pe_reject FALSE)
set(_enigma_pe_register_path "${ENIGMA_TEST_PE}")
if(NOT WIN32)
    # Locate test once and call it by absolute path; without a usable one
    # special files cannot be distinguished from regular files.
    find_program(ENIGMA_TEST_FILE_TOOL NAMES test)
    set(_enigma_test_tool_usable FALSE)
    if(ENIGMA_TEST_FILE_TOOL)
        # Probe on a known regular file: only result 0 is acceptable. A tool
        # that answers 0 for every path (such as /bin/true) is rejected by
        # the second probe on a known directory, which must answer 1.
        execute_process(COMMAND "${ENIGMA_TEST_FILE_TOOL}" -f "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt"
                        RESULT_VARIABLE _enigma_test_probe
                        OUTPUT_QUIET ERROR_QUIET
                        TIMEOUT 3)
        if(_enigma_test_probe STREQUAL "0")
            execute_process(COMMAND "${ENIGMA_TEST_FILE_TOOL}" -f "${CMAKE_CURRENT_SOURCE_DIR}"
                            RESULT_VARIABLE _enigma_test_dir_probe
                            OUTPUT_QUIET ERROR_QUIET
                            TIMEOUT 3)
            if(_enigma_test_dir_probe STREQUAL "1")
                set(_enigma_test_tool_usable TRUE)
            endif()
        endif()
    endif()
    if(NOT _enigma_test_tool_usable)
        message(STATUS "test command was not found or is not usable: special files cannot be excluded from ENIGMA_TEST_PE classification in this mode")
    endif()
    # Run the probe under a killable wrapper so a child stuck in an
    # uninterruptible stat cannot keep CMake from reaping its direct child.
    # Effective probe budget is 3 s (wrapper timeout); cmake's 4 s TIMEOUT is
    # the backstop for killing the wrapper, one second after its kill-after.
    set(_enigma_probe_budget 3)
    set(_enigma_probe_kill_deadline 4)
    find_program(ENIGMA_TEST_TIMEOUT_TOOL NAMES timeout)
    set(_enigma_test_timeout_usable FALSE)
    if(ENIGMA_TEST_TIMEOUT_TOOL)
        execute_process(COMMAND "${ENIGMA_TEST_TIMEOUT_TOOL}" -k 1 ${_enigma_probe_budget} "${CMAKE_COMMAND}" -E true
                        RESULT_VARIABLE _enigma_timeout_probe
                        OUTPUT_QUIET ERROR_QUIET
                        TIMEOUT ${_enigma_probe_kill_deadline})
        if(_enigma_timeout_probe STREQUAL "0")
            set(_enigma_test_timeout_usable TRUE)
        endif()
    endif()
    if(NOT _enigma_test_timeout_usable)
        message(STATUS "timeout command was not found or is not usable: the ENIGMA_TEST_PE probe runs directly without a killable wrapper (timeout ${_enigma_probe_kill_deadline} s)")
    endif()
    find_program(ENIGMA_STAT_TOOL NAMES stat)
    set(_enigma_stat_usable FALSE)
    if(ENIGMA_STAT_TOOL)
        execute_process(COMMAND "${ENIGMA_STAT_TOOL}" -L -c "%d:%i" "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt"
                        RESULT_VARIABLE _enigma_stat_probe
                        OUTPUT_VARIABLE _enigma_stat_out
                        ERROR_QUIET
                        OUTPUT_STRIP_TRAILING_WHITESPACE
                        TIMEOUT ${_enigma_probe_kill_deadline})
        if(_enigma_stat_probe STREQUAL "0" AND _enigma_stat_out MATCHES "^[0-9]+:[0-9]+$")
            set(_enigma_stat_usable TRUE)
        endif()
    endif()
    if(NOT _enigma_stat_usable)
        message(STATUS "stat command was not found or is not usable: file identity unavailable, falling back to canonical paths")
    endif()
    find_program(ENIGMA_FIND_TOOL NAMES find)
    set(_enigma_find_usable FALSE)
    if(ENIGMA_FIND_TOOL)
        execute_process(COMMAND "${ENIGMA_FIND_TOOL}" -L "${CMAKE_CURRENT_SOURCE_DIR}/CMakeLists.txt" -maxdepth 0 -printf "%D:%i"
                        RESULT_VARIABLE _enigma_find_probe
                        OUTPUT_VARIABLE _enigma_find_out
                        ERROR_QUIET
                        OUTPUT_STRIP_TRAILING_WHITESPACE
                        TIMEOUT ${_enigma_probe_kill_deadline})
        if(_enigma_find_probe STREQUAL "0" AND _enigma_find_out MATCHES "^[0-9]+:[0-9]+$")
            set(_enigma_find_usable TRUE)
        endif()
    endif()
    if(NOT _enigma_find_usable)
        message(STATUS "find command was not found or is not usable: file identity unavailable, falling back to canonical paths")
    endif()
    set(_enigma_identity_distrust_reported FALSE)
    # Resolve relative paths against the build directory, where ctest runs the
    # self-loading tests, and never open the path: test -f only stats it.
    function(enigma_absolute_path path result)
        if(IS_ABSOLUTE "${path}")
            set(${result} "${path}" PARENT_SCOPE)
        else()
            get_filename_component(_enigma_abs "${path}" ABSOLUTE BASE_DIR "${CMAKE_BINARY_DIR}")
            set(${result} "${_enigma_abs}" PARENT_SCOPE)
        endif()
    endfunction()
    set(_enigma_test_tool_distrusted FALSE)
    set(_enigma_test_tool_failed FALSE)
    set(_enigma_test_tool_failure_reported FALSE)
    set(_enigma_pe_probe_script "${CMAKE_BINARY_DIR}/enigma_pe_path_probe.cmake")
    file(WRITE "${_enigma_pe_probe_script}" [=[
set(_enigma_p "$ENV{ENIGMA_PE_PROBE_PATH}")
file(REAL_PATH "${_enigma_p}" _enigma_c)
file(WRITE "/dev/stdout" "${_enigma_c}\n")
set(_enigma_fid "UNKNOWN")
set(_enigma_find "$ENV{ENIGMA_FIND_TOOL}")
if(NOT _enigma_find STREQUAL "")
  execute_process(COMMAND "${_enigma_find}" -L "${_enigma_p}" -maxdepth 0 -printf "%D:%i"
                  RESULT_VARIABLE _enigma_fst
                  OUTPUT_VARIABLE _enigma_fst_out
                  ERROR_QUIET
                  OUTPUT_STRIP_TRAILING_WHITESPACE
                  TIMEOUT 2)
  if(_enigma_fst STREQUAL "0" AND _enigma_fst_out MATCHES "^[0-9]+:[0-9]+$")
    set(_enigma_fid "${_enigma_fst_out}")
  endif()
endif()
message(STATUS "ENIGMA_ID2=${_enigma_fid}")
if(EXISTS "${_enigma_p}")
  set(_enigma_e 1)
else()
  set(_enigma_e 0)
endif()
if(IS_DIRECTORY "${_enigma_p}")
  set(_enigma_d 1)
else()
  set(_enigma_d 0)
endif()
if(IS_SYMLINK "${_enigma_p}")
  set(_enigma_l 1)
else()
  set(_enigma_l 0)
endif()
set(_enigma_s -1)
if(_enigma_e AND NOT _enigma_d)
  file(SIZE "${_enigma_p}" _enigma_s)
endif()
message(STATUS "ENIGMA_PROBE exists=${_enigma_e} isdir=${_enigma_d} islink=${_enigma_l} size=${_enigma_s}")
]=])
    set(_enigma_pe_canon_script "${CMAKE_BINARY_DIR}/enigma_pe_canon_probe.cmake")
    file(WRITE "${_enigma_pe_canon_script}" [=[
set(_enigma_p "$ENV{ENIGMA_PE_PROBE_PATH}")
file(REAL_PATH "${_enigma_p}" _enigma_c)
file(WRITE "/dev/stdout" "${_enigma_c}\n")
set(_enigma_id "UNKNOWN")
set(_enigma_stat "$ENV{ENIGMA_STAT_TOOL}")
if(NOT _enigma_stat STREQUAL "")
  execute_process(COMMAND "${_enigma_stat}" -L -c "%d:%i" "${_enigma_p}"
                  RESULT_VARIABLE _enigma_st
                  OUTPUT_VARIABLE _enigma_st_out
                  ERROR_QUIET
                  OUTPUT_STRIP_TRAILING_WHITESPACE
                  TIMEOUT 2)
  if(_enigma_st STREQUAL "0" AND _enigma_st_out MATCHES "^[0-9]+:[0-9]+$")
    set(_enigma_id "${_enigma_st_out}")
  endif()
endif()
message(STATUS "ENIGMA_ID=${_enigma_id}")
]=])
    function(enigma_canonicalize_path path canon_out id_out)
        set(_enigma_c "")
        set(_enigma_id "")
        set(ENV{ENIGMA_PE_PROBE_PATH} "${path}")
        if(_enigma_stat_usable)
            set(ENV{ENIGMA_STAT_TOOL} "${ENIGMA_STAT_TOOL}")
        else()
            set(ENV{ENIGMA_STAT_TOOL} "")
        endif()
        if(_enigma_test_timeout_usable)
            execute_process(COMMAND "${ENIGMA_TEST_TIMEOUT_TOOL}" -k 1 ${_enigma_probe_budget} "${CMAKE_COMMAND}" -P "${_enigma_pe_canon_script}"
                            RESULT_VARIABLE _enigma_ccres
                            OUTPUT_VARIABLE _enigma_ccout
                            ERROR_QUIET
                            TIMEOUT ${_enigma_probe_kill_deadline})
        else()
            execute_process(COMMAND "${CMAKE_COMMAND}" -P "${_enigma_pe_canon_script}"
                            RESULT_VARIABLE _enigma_ccres
                            OUTPUT_VARIABLE _enigma_ccout
                            ERROR_QUIET
                            TIMEOUT ${_enigma_probe_kill_deadline})
        endif()
        unset(ENV{ENIGMA_PE_PROBE_PATH})
        unset(ENV{ENIGMA_STAT_TOOL})
        string(FIND "${_enigma_ccout}" "\n" _enigma_ccnl)
        if(_enigma_ccnl GREATER -1)
            string(SUBSTRING "${_enigma_ccout}" 0 ${_enigma_ccnl} _enigma_c)
            if(_enigma_c MATCHES "^-- (.*)$")
                set(_enigma_c "${CMAKE_MATCH_1}")
            endif()
            math(EXPR _enigma_ccrest "${_enigma_ccnl} + 1")
            string(LENGTH "${_enigma_ccout}" _enigma_cclen)
            math(EXPR _enigma_ccbodylen "${_enigma_cclen} - ${_enigma_ccrest}")
            string(SUBSTRING "${_enigma_ccout}" ${_enigma_ccrest} ${_enigma_ccbodylen} _enigma_ccbody)
            if(_enigma_ccbody MATCHES "ENIGMA_ID=([^ \n\r]+)")
                set(_enigma_id "${CMAKE_MATCH_1}")
            endif()
        endif()
        if(_enigma_id STREQUAL "UNKNOWN")
            set(_enigma_id "")
        endif()
        set(${canon_out} "${_enigma_c}" PARENT_SCOPE)
        set(${id_out} "${_enigma_id}" PARENT_SCOPE)
    endfunction()
    function(enigma_probe_facts path status_out reason_out canon_out exists_out isdir_out islink_out size_out id2_out)
        set(_enigma_status "FAILED")
        set(_enigma_probe_reason "")
        set(_enigma_canon "")
        set(_enigma_e "")
        set(_enigma_d "")
        set(_enigma_l "")
        set(_enigma_s "")
        set(_enigma_id2 "")
        set(ENV{ENIGMA_PE_PROBE_PATH} "${path}")
        if(_enigma_find_usable)
            set(ENV{ENIGMA_FIND_TOOL} "${ENIGMA_FIND_TOOL}")
        else()
            set(ENV{ENIGMA_FIND_TOOL} "")
        endif()
        if(_enigma_test_timeout_usable)
            execute_process(COMMAND "${ENIGMA_TEST_TIMEOUT_TOOL}" -k 1 ${_enigma_probe_budget} "${CMAKE_COMMAND}" -P "${_enigma_pe_probe_script}"
                            RESULT_VARIABLE _enigma_fs_result
                            OUTPUT_VARIABLE _enigma_fs_out
                            ERROR_QUIET
                            TIMEOUT ${_enigma_probe_kill_deadline})
        else()
            execute_process(COMMAND "${CMAKE_COMMAND}" -P "${_enigma_pe_probe_script}"
                            RESULT_VARIABLE _enigma_fs_result
                            OUTPUT_VARIABLE _enigma_fs_out
                            ERROR_QUIET
                            TIMEOUT ${_enigma_probe_kill_deadline})
        endif()
        unset(ENV{ENIGMA_PE_PROBE_PATH})
        unset(ENV{ENIGMA_FIND_TOOL})
        set(_enigma_canon_line "")
        set(_enigma_body "")
        string(FIND "${_enigma_fs_out}" "\n" _enigma_nl)
        if(_enigma_nl GREATER -1)
            string(SUBSTRING "${_enigma_fs_out}" 0 ${_enigma_nl} _enigma_canon_line)
            if(_enigma_canon_line MATCHES "^-- (.*)$")
                set(_enigma_canon_line "${CMAKE_MATCH_1}")
            endif()
            math(EXPR _enigma_body_start "${_enigma_nl} + 1")
            string(LENGTH "${_enigma_fs_out}" _enigma_fs_len)
            math(EXPR _enigma_body_len "${_enigma_fs_len} - ${_enigma_body_start}")
            string(SUBSTRING "${_enigma_fs_out}" ${_enigma_body_start} ${_enigma_body_len} _enigma_body)
        endif()
        set(_enigma_canon "${_enigma_canon_line}")
        if(_enigma_body MATCHES "ENIGMA_ID2=([^ \n\r]+)")
            set(_enigma_id2 "${CMAKE_MATCH_1}")
        endif()
        if(_enigma_id2 STREQUAL "UNKNOWN")
            set(_enigma_id2 "")
        endif()
        if(NOT _enigma_fs_result STREQUAL "0")
            set(_enigma_wrapper_note "")
            set(_enigma_effective_budget ${_enigma_probe_kill_deadline})
            if(_enigma_test_timeout_usable)
                set(_enigma_effective_budget ${_enigma_probe_budget})
            else()
                set(_enigma_wrapper_note " (probe ran without a killable timeout wrapper)")
            endif()
            if(_enigma_fs_result STREQUAL "124" OR _enigma_fs_result STREQUAL "137"
               OR _enigma_fs_result MATCHES "timeout")
                set(_enigma_probe_reason "timed out after ${_enigma_effective_budget} s${_enigma_wrapper_note}")
            else()
                set(_enigma_probe_reason "failed with result '${_enigma_fs_result}'${_enigma_wrapper_note}")
            endif()
        elseif(_enigma_body MATCHES "ENIGMA_PROBE exists=([01]) isdir=([01]) islink=([01]) size=(-?[0-9]+)")
            set(_enigma_status "OK")
            set(_enigma_e "${CMAKE_MATCH_1}")
            set(_enigma_d "${CMAKE_MATCH_2}")
            set(_enigma_l "${CMAKE_MATCH_3}")
            set(_enigma_s "${CMAKE_MATCH_4}")
        else()
            set(_enigma_probe_reason "produced no probe output")
        endif()
        set(${status_out} "${_enigma_status}" PARENT_SCOPE)
        set(${reason_out} "${_enigma_probe_reason}" PARENT_SCOPE)
        set(${canon_out} "${_enigma_canon}" PARENT_SCOPE)
        set(${exists_out} "${_enigma_e}" PARENT_SCOPE)
        set(${isdir_out} "${_enigma_d}" PARENT_SCOPE)
        set(${islink_out} "${_enigma_l}" PARENT_SCOPE)
        set(${size_out} "${_enigma_s}" PARENT_SCOPE)
        set(${id2_out} "${_enigma_id2}" PARENT_SCOPE)
    endfunction()
    function(enigma_classify_path path result reason kind canonical id2_out)
        set(_enigma_r "NOT_REGULAR")
        set(_enigma_rs "")
        set(_enigma_k "")
        set(_enigma_canonical "")
        set(_enigma_id2 "")
        enigma_probe_facts("${path}" _enigma_probe_status _enigma_probe_reason _enigma_pcanon
                           _enigma_cmake_exists _enigma_cmake_isdir _enigma_cmake_islink _enigma_cmake_size _enigma_id2)
        if(NOT _enigma_probe_status STREQUAL "OK")
            set(_enigma_r "UNCLASSIFIED")
            set(_enigma_rs "${_enigma_probe_reason}")
            if(_enigma_pcanon STREQUAL "")
                set(_enigma_canonical "")
            else()
                set(_enigma_canonical "${_enigma_pcanon}")
            endif()
        else()
            set(_enigma_canonical "${_enigma_pcanon}")
            if(_enigma_canonical STREQUAL "")
                set(_enigma_canonical "${path}")
            endif()
            set(_enigma_cmake_regular FALSE)
            if(_enigma_cmake_exists STREQUAL "1")
                if(NOT _enigma_cmake_isdir STREQUAL "1")
                    set(_enigma_cmake_regular TRUE)
                endif()
            endif()
            set(_enigma_nonreg_kind "other")
            if(NOT _enigma_cmake_exists STREQUAL "1")
                set(_enigma_nonreg_kind "missing")
            elseif(_enigma_cmake_isdir STREQUAL "1")
                set(_enigma_nonreg_kind "directory")
            elseif(_enigma_cmake_size EQUAL 0)
                set(_enigma_nonreg_kind "FIFO/special")
            endif()
            if(NOT _enigma_test_tool_usable OR _enigma_test_tool_distrusted)
                if(_enigma_cmake_regular)
                    set(_enigma_r "REGULAR")
                else()
                    set(_enigma_r "NOT_REGULAR")
                    set(_enigma_k "${_enigma_nonreg_kind}")
                endif()
            else()
                execute_process(COMMAND "${ENIGMA_TEST_FILE_TOOL}" -f "${path}"
                                RESULT_VARIABLE _enigma_test_result
                                OUTPUT_QUIET ERROR_QUIET
                                TIMEOUT 3)
                if(_enigma_test_result STREQUAL "0")
                    if(_enigma_cmake_regular)
                        set(_enigma_r "REGULAR")
                    else()
                        if(NOT _enigma_test_tool_distrusted)
                            message(STATUS "test command is inconsistent with CMake's own checks: special files cannot be excluded from ENIGMA_TEST_PE classification in this mode")
                            set(_enigma_test_tool_distrusted TRUE PARENT_SCOPE)
                        endif()
                        set(_enigma_r "NOT_REGULAR")
                        set(_enigma_k "${_enigma_nonreg_kind}")
                    endif()
                elseif(_enigma_test_result STREQUAL "1")
                    if(_enigma_cmake_regular)
                        # A FIFO has size 0; only a non-empty existing non-directory
                        # contradicts the tool's "not a regular file" answer.
                        if(_enigma_cmake_size GREATER 0)
                            if(NOT _enigma_test_tool_distrusted)
                                message(STATUS "test command is inconsistent with CMake's own checks: special files cannot be excluded from ENIGMA_TEST_PE classification in this mode")
                                set(_enigma_test_tool_distrusted TRUE PARENT_SCOPE)
                            endif()
                            set(_enigma_r "REGULAR")
                        else()
                            set(_enigma_r "NOT_REGULAR")
                            set(_enigma_k "${_enigma_nonreg_kind}")
                        endif()
                    else()
                        set(_enigma_r "NOT_REGULAR")
                        set(_enigma_k "${_enigma_nonreg_kind}")
                    endif()
                else()
                    # The tool failed to answer: classify this path with the bounded
                    # CMake-side facts (existing non-directory counts as usable).
                    if(_enigma_cmake_regular)
                        set(_enigma_r "REGULAR")
                    else()
                        set(_enigma_r "NOT_REGULAR")
                        set(_enigma_k "${_enigma_nonreg_kind}")
                    endif()
                    set(_enigma_test_tool_failed TRUE PARENT_SCOPE)
                    if(NOT _enigma_test_tool_failure_reported)
                        if(_enigma_test_result MATCHES "timeout")
                            set(_enigma_tool_reason "timed out after 3 s")
                        else()
                            set(_enigma_tool_reason "failed with result '${_enigma_test_result}'")
                        endif()
                        message(WARNING "test command ${_enigma_tool_reason} while checking '${path}'; using CMake's own check")
                        set(_enigma_test_tool_failure_reported TRUE PARENT_SCOPE)
                    endif()
                endif()
            endif()
        endif()
        set(${result} "${_enigma_r}" PARENT_SCOPE)
        set(${reason} "${_enigma_rs}" PARENT_SCOPE)
        set(${kind} "${_enigma_k}" PARENT_SCOPE)
        set(${canonical} "${_enigma_canonical}" PARENT_SCOPE)
        set(${id2_out} "${_enigma_id2}" PARENT_SCOPE)
    endfunction()
    # Ghidra's samples come first: they are PE32 with resources and hundreds of
    # functions. The checked-in PE32+ is tiny and serves where Ghidra is absent.
    set(_enigma_pe_candidates_raw
        "$ENV{GHIDRA_DIR}/docs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe"
        "/opt/ghidra/docs/GhidraClass/ExerciseFiles/WinhelloCPP/WinHelloCPP.exe"
        "/opt/ghidra/docs/GhidraClass/ExerciseFiles/VersionTracking/WallaceSrc.exe"
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/pe_test.bin")
    set(_enigma_pe_candidates "")
    foreach(candidate ${_enigma_pe_candidates_raw})
        enigma_absolute_path("${candidate}" _enigma_candidate_abs)
        list(FIND _enigma_pe_candidates "${_enigma_candidate_abs}" _enigma_candidate_idx)
        if(_enigma_candidate_idx EQUAL -1)
            list(APPEND _enigma_pe_candidates "${_enigma_candidate_abs}")
        endif()
    endforeach()
    if("${ENIGMA_TEST_PE}" STREQUAL "")
        set(_enigma_pe_auto "")
        set(_enigma_pe_seen_conclusive_keys "")
        set(_enigma_pe_seen_conclusive_paths "")
        set(_enigma_pe_seen_conclusive_raw "")
        set(_enigma_pe_seen_conclusive_ids "")
        set(_enigma_pe_unclassified_warn_keys "")
        set(_enigma_pe_skip_pairs "")
        set(_enigma_pe_skipped_count 0)
        set(_enigma_pe_missing_count 0)
        set(_enigma_pe_directory_count 0)
        set(_enigma_pe_fifo_count 0)
        set(_enigma_pe_other_count 0)
        set(_enigma_pe_has_timeout FALSE)
        foreach(candidate ${_enigma_pe_candidates})
            list(FIND _enigma_pe_seen_conclusive_paths "${candidate}" _enigma_pe_seen_idx)
            list(FIND _enigma_pe_seen_conclusive_raw "${candidate}" _enigma_pe_raw_idx)
            if(_enigma_pe_seen_idx GREATER -1 OR _enigma_pe_raw_idx GREATER -1)
                continue()
            endif()
            set(_enigma_canon "")
            set(_enigma_id1 "")
            enigma_canonicalize_path("${candidate}" _enigma_canon _enigma_id1)
            set(_enigma_candidate_display "${candidate}")
            if(NOT _enigma_canon STREQUAL "")
                set(_enigma_candidate_display "${_enigma_canon}")
            endif()
            if(NOT _enigma_canon STREQUAL "")
                list(FIND _enigma_pe_seen_conclusive_paths "${_enigma_canon}" _enigma_path_idx)
                if(_enigma_path_idx GREATER -1)
                    continue()
                endif()
            endif()
            if(NOT _enigma_id1 STREQUAL "")
                list(FIND _enigma_pe_seen_conclusive_ids "${_enigma_id1}" _enigma_id_idx)
                if(_enigma_id_idx GREATER -1)
                    continue()
                endif()
            endif()
            set(_enigma_candidate_id2 "")
            enigma_classify_path("${candidate}" _enigma_candidate_status _enigma_candidate_reason _enigma_candidate_kind _enigma_candidate_probe_canon _enigma_candidate_id2)
            if(NOT _enigma_candidate_probe_canon STREQUAL "")
                if(_enigma_canon STREQUAL "")
                    set(_enigma_canon "${_enigma_candidate_probe_canon}")
                endif()
                if("${_enigma_candidate_display}" STREQUAL "${candidate}")
                    set(_enigma_candidate_display "${_enigma_canon}")
                endif()
            endif()
            set(_enigma_trusted_id "")
            set(_enigma_identity_note "")
            if(NOT _enigma_id1 STREQUAL "" AND NOT _enigma_candidate_id2 STREQUAL "")
                if(_enigma_id1 STREQUAL _enigma_candidate_id2)
                    set(_enigma_trusted_id "${_enigma_id1}")
                else()
                    if(NOT _enigma_identity_distrust_reported)
                        message(WARNING "file identity was distrusted (stat and find disagree): falling back to canonical paths")
                        set(_enigma_identity_distrust_reported TRUE)
                    endif()
                    if(NOT _enigma_canon STREQUAL "")
                        set(_enigma_identity_note "; file identity distrusted, using canonical path")
                    else()
                        set(_enigma_identity_note "; file identity distrusted")
                    endif()
                endif()
            else()
                if(NOT _enigma_id1 STREQUAL "" OR NOT _enigma_candidate_id2 STREQUAL "")
                    if(_enigma_stat_usable AND _enigma_find_usable)
                        if(NOT _enigma_identity_distrust_reported)
                            message(WARNING "file identity was distrusted (stat or find output malformed): falling back to canonical paths")
                            set(_enigma_identity_distrust_reported TRUE)
                        endif()
                        if(NOT _enigma_canon STREQUAL "")
                            set(_enigma_identity_note "; file identity distrusted, using canonical path")
                        else()
                            set(_enigma_identity_note "; file identity distrusted")
                        endif()
                    elseif(NOT _enigma_canon STREQUAL "")
                        set(_enigma_identity_note "; file identity unavailable, using canonical path")
                    else()
                        set(_enigma_identity_note "; file identity unavailable")
                    endif()
                elseif(NOT _enigma_canon STREQUAL "")
                    set(_enigma_identity_note "; file identity unavailable, using canonical path")
                else()
                    set(_enigma_identity_note "; file identity unavailable")
                endif()
            endif()
            if(NOT _enigma_trusted_id STREQUAL "")
                set(_enigma_key "ID|${_enigma_trusted_id}")
            elseif(NOT _enigma_canon STREQUAL "")
                set(_enigma_key "CANON|${_enigma_canon}")
            else()
                set(_enigma_key "RAW|${candidate}")
            endif()
            list(FIND _enigma_pe_seen_conclusive_keys "${_enigma_key}" _enigma_key_idx)
            if(_enigma_key_idx GREATER -1)
                continue()
            endif()
            if(_enigma_candidate_status STREQUAL "UNCLASSIFIED")
                set(_enigma_final_reason "${_enigma_candidate_reason}")
                if(_enigma_canon STREQUAL "")
                    string(APPEND _enigma_final_reason "; canonical path unavailable, using string form")
                    set(_enigma_candidate_display "${candidate}")
                endif()
                string(APPEND _enigma_final_reason "${_enigma_identity_note}")
                list(FIND _enigma_pe_unclassified_warn_keys "${_enigma_key}" _enigma_widx)
                if(_enigma_widx EQUAL -1)
                    list(APPEND _enigma_pe_unclassified_warn_keys "${_enigma_key}")
                    message(WARNING "ENIGMA_TEST_PE candidate '${_enigma_candidate_display}' could not be classified: ${_enigma_final_reason}; skipping it")
                    if(_enigma_pe_skipped_count GREATER 0)
                        string(APPEND _enigma_pe_skip_pairs ", ")
                    endif()
                    string(APPEND _enigma_pe_skip_pairs "'${_enigma_candidate_display}' (${_enigma_final_reason})")
                    math(EXPR _enigma_pe_skipped_count "${_enigma_pe_skipped_count} + 1")
                    if(_enigma_final_reason MATCHES "timed out")
                        set(_enigma_pe_has_timeout TRUE)
                    endif()
                endif()
            else()
                list(APPEND _enigma_pe_seen_conclusive_keys "${_enigma_key}")
                if(NOT _enigma_canon STREQUAL "")
                    list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_canon}")
                endif()
                list(APPEND _enigma_pe_seen_conclusive_raw "${candidate}")
                list(FIND _enigma_pe_seen_conclusive_paths "${_enigma_candidate_display}" _enigma_disp_idx)
                if(_enigma_disp_idx EQUAL -1)
                    list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_candidate_display}")
                endif()
                if(NOT _enigma_trusted_id STREQUAL "")
                    list(APPEND _enigma_pe_seen_conclusive_ids "${_enigma_trusted_id}")
                endif()
                if(_enigma_candidate_status STREQUAL "REGULAR")
                    set(_enigma_pe_auto "${_enigma_candidate_display}")
                    break()
                elseif(_enigma_candidate_kind STREQUAL "missing")
                    math(EXPR _enigma_pe_missing_count "${_enigma_pe_missing_count} + 1")
                elseif(_enigma_candidate_kind STREQUAL "directory")
                    math(EXPR _enigma_pe_directory_count "${_enigma_pe_directory_count} + 1")
                elseif(_enigma_candidate_kind STREQUAL "FIFO/special")
                    math(EXPR _enigma_pe_fifo_count "${_enigma_pe_fifo_count} + 1")
                else()
                    math(EXPR _enigma_pe_other_count "${_enigma_pe_other_count} + 1")
                endif()
            endif()
        endforeach()
        if("${_enigma_pe_auto}" STREQUAL "")
            if(_enigma_pe_skipped_count EQUAL 0
               AND _enigma_pe_missing_count GREATER 0
               AND _enigma_pe_directory_count EQUAL 0
               AND _enigma_pe_fifo_count EQUAL 0
               AND _enigma_pe_other_count EQUAL 0)
                message(WARNING "No PE candidate exists: the candidate list has no existing file, so the five self-loading tests will not get a PE binary. Pass -DENIGMA_TEST_PE=<existing PE> or install Ghidra's samples.")
            else()
                set(_enigma_pe_summary "No PE candidate was selected:")
                if(_enigma_pe_skipped_count GREATER 0)
                    string(APPEND _enigma_pe_summary " ${_enigma_pe_skipped_count} distinct path(s) could not be classified: ${_enigma_pe_skip_pairs}.")
                endif()
                set(_enigma_pe_class_parts "")
                if(_enigma_pe_missing_count GREATER 0)
                    list(APPEND _enigma_pe_class_parts "missing ${_enigma_pe_missing_count}")
                endif()
                if(_enigma_pe_directory_count GREATER 0)
                    list(APPEND _enigma_pe_class_parts "directory ${_enigma_pe_directory_count}")
                endif()
                if(_enigma_pe_fifo_count GREATER 0)
                    list(APPEND _enigma_pe_class_parts "FIFO/special ${_enigma_pe_fifo_count}")
                endif()
                if(_enigma_pe_other_count GREATER 0)
                    list(APPEND _enigma_pe_class_parts "other ${_enigma_pe_other_count}")
                endif()
                if(_enigma_pe_class_parts)
                    string(REPLACE ";" ", " _enigma_pe_class_text "${_enigma_pe_class_parts}")
                    string(APPEND _enigma_pe_summary " Classified paths: ${_enigma_pe_class_text}.")
                endif()
                if(_enigma_pe_has_timeout)
                    string(APPEND _enigma_pe_summary " The timed-out paths may be slow or unreachable.")
                endif()
                string(APPEND _enigma_pe_summary " Pass -DENIGMA_TEST_PE=<existing PE> or fix the listed cause.")
                message(WARNING "${_enigma_pe_summary}")
            endif()
            set(_enigma_pe_reject TRUE)
        else()
            set(ENIGMA_TEST_PE "${_enigma_pe_auto}" CACHE FILEPATH "PE binary used by self-loading tests" FORCE)
            set(_enigma_pe_register_path "${_enigma_pe_auto}")
        endif()
    else()
        enigma_absolute_path("${ENIGMA_TEST_PE}" _enigma_cached_abs)
        set(_enigma_cached_reason "")
        set(_enigma_cached_canon "")
        set(_enigma_cached_id2 "")
        enigma_classify_path("${_enigma_cached_abs}" _enigma_cached_status _enigma_cached_reason _enigma_cached_kind _enigma_cached_canon _enigma_cached_id2)
        if(_enigma_cached_status STREQUAL "UNCLASSIFIED")
            set(_enigma_cached_msg_reason "${_enigma_cached_reason}")
            if(_enigma_cached_canon STREQUAL "")
                string(APPEND _enigma_cached_msg_reason "; canonical path unavailable, using string form")
            endif()
            if(_enigma_cached_id2 STREQUAL "")
                string(APPEND _enigma_cached_msg_reason "; file identity unavailable")
            endif()
            message(WARNING "ENIGMA_TEST_PE is set to '${ENIGMA_TEST_PE}', which could not be classified: ${_enigma_cached_msg_reason}; keeping it")
            set(_enigma_pe_reject TRUE)
        else()
            # The automatic candidate is used for the switch advice and can
            # expose a tool that contradicted CMake on the cached path.
            set(_enigma_pe_auto "")
            set(_enigma_pe_seen_conclusive_keys "")
            set(_enigma_pe_seen_conclusive_paths "")
            set(_enigma_pe_seen_conclusive_raw "")
            set(_enigma_pe_seen_conclusive_ids "")
            set(_enigma_pe_unclassified_warn_keys "")
            list(APPEND _enigma_pe_seen_conclusive_raw "${_enigma_cached_abs}")
            set(_enigma_cached_ccanon "")
            set(_enigma_cached_id1 "")
            enigma_canonicalize_path("${_enigma_cached_abs}" _enigma_cached_ccanon _enigma_cached_id1)
            if(NOT _enigma_cached_canon STREQUAL "")
                list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_cached_canon}")
            elseif(NOT _enigma_cached_ccanon STREQUAL "")
                list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_cached_ccanon}")
            endif()
            if(NOT _enigma_cached_id1 STREQUAL "" AND _enigma_cached_id1 STREQUAL _enigma_cached_id2)
                list(APPEND _enigma_pe_seen_conclusive_keys "ID|${_enigma_cached_id1}")
                list(APPEND _enigma_pe_seen_conclusive_ids "${_enigma_cached_id1}")
            elseif(NOT _enigma_cached_canon STREQUAL "")
                list(APPEND _enigma_pe_seen_conclusive_keys "CANON|${_enigma_cached_canon}")
            else()
                list(APPEND _enigma_pe_seen_conclusive_keys "RAW|${_enigma_cached_abs}")
            endif()
            foreach(candidate ${_enigma_pe_candidates})
                list(FIND _enigma_pe_seen_conclusive_paths "${candidate}" _enigma_pe_seen_idx)
                list(FIND _enigma_pe_seen_conclusive_raw "${candidate}" _enigma_pe_raw_idx)
                if(_enigma_pe_seen_idx GREATER -1 OR _enigma_pe_raw_idx GREATER -1)
                    continue()
                endif()
                set(_enigma_canon "")
                set(_enigma_id1 "")
                enigma_canonicalize_path("${candidate}" _enigma_canon _enigma_id1)
                set(_enigma_candidate_display "${candidate}")
                if(NOT _enigma_canon STREQUAL "")
                    set(_enigma_candidate_display "${_enigma_canon}")
                endif()
                if(NOT _enigma_canon STREQUAL "")
                    list(FIND _enigma_pe_seen_conclusive_paths "${_enigma_canon}" _enigma_path_idx)
                    if(_enigma_path_idx GREATER -1)
                        continue()
                    endif()
                endif()
                if(NOT _enigma_id1 STREQUAL "")
                    list(FIND _enigma_pe_seen_conclusive_ids "${_enigma_id1}" _enigma_id_idx)
                    if(_enigma_id_idx GREATER -1)
                        continue()
                    endif()
                endif()
                set(_enigma_candidate_id2 "")
                enigma_classify_path("${candidate}" _enigma_candidate_status _enigma_candidate_reason _enigma_candidate_kind _enigma_candidate_probe_canon _enigma_candidate_id2)
                if(NOT _enigma_candidate_probe_canon STREQUAL "")
                    if(_enigma_canon STREQUAL "")
                        set(_enigma_canon "${_enigma_candidate_probe_canon}")
                    endif()
                    if("${_enigma_candidate_display}" STREQUAL "${candidate}")
                        set(_enigma_candidate_display "${_enigma_canon}")
                    endif()
                endif()
                set(_enigma_trusted_id "")
                if(NOT _enigma_id1 STREQUAL "" AND NOT _enigma_candidate_id2 STREQUAL "")
                    if(_enigma_id1 STREQUAL _enigma_candidate_id2)
                        set(_enigma_trusted_id "${_enigma_id1}")
                    else()
                        if(NOT _enigma_identity_distrust_reported)
                            message(WARNING "file identity was distrusted (stat and find disagree): falling back to canonical paths")
                            set(_enigma_identity_distrust_reported TRUE)
                        endif()
                    endif()
                endif()
                if(NOT _enigma_trusted_id STREQUAL "")
                    set(_enigma_key "ID|${_enigma_trusted_id}")
                elseif(NOT _enigma_canon STREQUAL "")
                    set(_enigma_key "CANON|${_enigma_canon}")
                else()
                    set(_enigma_key "RAW|${candidate}")
                endif()
                list(FIND _enigma_pe_seen_conclusive_keys "${_enigma_key}" _enigma_key_idx)
                if(_enigma_key_idx GREATER -1)
                    continue()
                endif()
                if(_enigma_candidate_status STREQUAL "REGULAR")
                    list(APPEND _enigma_pe_seen_conclusive_keys "${_enigma_key}")
                    if(NOT _enigma_canon STREQUAL "")
                        list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_canon}")
                    endif()
                    list(APPEND _enigma_pe_seen_conclusive_raw "${candidate}")
                    if(NOT _enigma_trusted_id STREQUAL "")
                        list(APPEND _enigma_pe_seen_conclusive_ids "${_enigma_trusted_id}")
                    endif()
                    set(_enigma_pe_auto "${_enigma_candidate_display}")
                    break()
                elseif(_enigma_candidate_status STREQUAL "UNCLASSIFIED")
                    set(_enigma_final_reason "${_enigma_candidate_reason}")
                    if(_enigma_canon STREQUAL "")
                        string(APPEND _enigma_final_reason "; canonical path unavailable, using string form")
                    endif()
                    if(_enigma_trusted_id STREQUAL "")
                        if(NOT _enigma_canon STREQUAL "")
                            string(APPEND _enigma_final_reason "; file identity unavailable, using canonical path")
                        else()
                            string(APPEND _enigma_final_reason "; file identity unavailable")
                        endif()
                    endif()
                    list(FIND _enigma_pe_unclassified_warn_keys "${_enigma_key}" _enigma_widx)
                    if(_enigma_widx EQUAL -1)
                        list(APPEND _enigma_pe_unclassified_warn_keys "${_enigma_key}")
                        message(WARNING "ENIGMA_TEST_PE candidate '${_enigma_candidate_display}' could not be classified: ${_enigma_final_reason}; skipping it")
                    endif()
                else()
                    list(APPEND _enigma_pe_seen_conclusive_keys "${_enigma_key}")
                    if(NOT _enigma_canon STREQUAL "")
                        list(APPEND _enigma_pe_seen_conclusive_paths "${_enigma_canon}")
                    endif()
                    list(APPEND _enigma_pe_seen_conclusive_raw "${candidate}")
                    if(NOT _enigma_trusted_id STREQUAL "")
                        list(APPEND _enigma_pe_seen_conclusive_ids "${_enigma_trusted_id}")
                    endif()
                endif()
            endforeach()
            if(_enigma_test_tool_distrusted)
                enigma_classify_path("${_enigma_cached_abs}" _enigma_cached_status _enigma_cached_reason _enigma_cached_kind _enigma_cached_canon _enigma_cached_id2)
            endif()
            if(_enigma_cached_status STREQUAL "NOT_REGULAR")
                message(WARNING "ENIGMA_TEST_PE is set to '${ENIGMA_TEST_PE}', which is not a regular file; keeping it")
                set(_enigma_pe_reject TRUE)
            elseif(_enigma_cached_status STREQUAL "REGULAR")
                set(_enigma_pe_register_path "${_enigma_cached_abs}")
                if(NOT _enigma_test_tool_distrusted
                   AND NOT _enigma_test_tool_failed
                   AND NOT "${_enigma_pe_auto}" STREQUAL ""
                   AND NOT "${_enigma_cached_abs}" STREQUAL "${_enigma_pe_auto}")
                    message(STATUS "ENIGMA_TEST_PE is set to '${ENIGMA_TEST_PE}', while the first existing candidate is '${_enigma_pe_auto}'. Run `cmake -UENIGMA_TEST_PE -S . -B <dir>` to switch to automatic selection; `-DENIGMA_TEST_PE=` returns the tree to automatic selection.")
                endif()
            else()
                message(WARNING "ENIGMA_TEST_PE is set to '${ENIGMA_TEST_PE}', which could not be classified: ${_enigma_cached_reason}; keeping it")
                set(_enigma_pe_reject TRUE)
            endif()
        endif()
    endif()
endif()
if(ENIGMA_TEST_PE AND NOT _enigma_pe_reject)
    set_tests_properties(
        enigma_test_decompiler enigma_test_loader enigma_test_headless_suite
        enigma_test_analyzer_integration enigma_test_decomp_interface
        PROPERTIES ENVIRONMENT "ENIGMA_TEST_BINARY=${_enigma_pe_register_path}")
    message(STATUS "PE self-tests use: ${_enigma_pe_register_path}")
endif()

find_program(LLVM_STRIP_EXECUTABLE NAMES llvm-strip)
if(LLVM_STRIP_EXECUTABLE)
    set(STRIPPED_DIR "${CMAKE_CURRENT_SOURCE_DIR}/test_binaries")
    file(MAKE_DIRECTORY "${STRIPPED_DIR}")
    foreach(base x64_dyn aarch64_pie_dyn)
        set(src_elf "${CMAKE_CURRENT_SOURCE_DIR}/tests/corpus/${base}.elf")
        set(dst_elf "${STRIPPED_DIR}/${base}_stripped.elf")
        if(base STREQUAL "aarch64_pie_dyn")
            set(dst_elf "${STRIPPED_DIR}/aarch64_dyn_stripped.elf")
        endif()
        add_custom_command(OUTPUT "${dst_elf}"
            COMMAND "${CMAKE_COMMAND}" -E copy "${src_elf}" "${dst_elf}"
            COMMAND "${LLVM_STRIP_EXECUTABLE}" --strip-all "${dst_elf}"
            DEPENDS "${src_elf}" VERBATIM)
        list(APPEND STRIPPED_FIXTURES "${dst_elf}")
    endforeach()
    add_custom_target(stripped_fixtures DEPENDS ${STRIPPED_FIXTURES})
    add_dependencies(enigma_test_elf_pltgot stripped_fixtures)
endif()

# Single-function driver, its test and the install rules
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../driver ${CMAKE_BINARY_DIR}/driver)

# The same as a library for other programs, its tests and the install rules
add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../api ${CMAKE_BINARY_DIR}/api)
