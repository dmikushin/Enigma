# Enigma::decompiler: a shared library with the interface of enigma/Decompiler.h, for
# programs that decompile single functions in their own process.
include(GNUInstallDirs)
set(ENIGMA_INSTALL_DATADIR "${CMAKE_INSTALL_DATADIR}/enigma")
file(RELATIVE_PATH ENIGMA_API_SPECS_FROM_LIB
    "/prefix/${CMAKE_INSTALL_LIBDIR}" "/prefix/${ENIGMA_INSTALL_DATADIR}/sleigh")

add_library(enigma_decompiler SHARED Decompiler.cpp)
add_library(Enigma::decompiler ALIAS enigma_decompiler)
set_target_properties(enigma_decompiler PROPERTIES
    EXPORT_NAME decompiler
    VERSION ${PROJECT_VERSION} SOVERSION ${PROJECT_VERSION_MAJOR}
    CXX_VISIBILITY_PRESET hidden VISIBILITY_INLINES_HIDDEN ON)
target_include_directories(enigma_decompiler PUBLIC
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include> $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
target_include_directories(enigma_decompiler SYSTEM PRIVATE ${CMAKE_SOURCE_DIR}/src/decompiler)
target_compile_features(enigma_decompiler PUBLIC cxx_std_17)
target_compile_definitions(enigma_decompiler PRIVATE
    ENIGMA_SLEIGH_DIR="${ENIGMA_SLEIGH_DIR}" ENIGMA_API_SPECS_FROM_LIB="${ENIGMA_API_SPECS_FROM_LIB}")
target_link_libraries(enigma_decompiler PRIVATE enigma_engine ${CMAKE_DL_LIBS})
if(UNIX AND NOT APPLE)
    # The engine stays private: its symbols must not meet those of the host program.
    target_link_options(enigma_decompiler PRIVATE "LINKER:--exclude-libs,ALL")
endif()
enigma_apply_warning_policy(enigma_decompiler)

# cmake --install BUILD --component api
install(TARGETS enigma_decompiler EXPORT Enigma
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT api
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT api
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT api)
# cmake --install BUILD --component driver: enigma-decompile-one needs the library too
install(TARGETS enigma_decompiler
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT driver
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR} COMPONENT driver NAMELINK_SKIP)
install(FILES include/enigma/Decompiler.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/enigma COMPONENT api)
install(EXPORT Enigma NAMESPACE Enigma:: FILE EnigmaConfig.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/Enigma COMPONENT api)
install(DIRECTORY ${ENIGMA_SLEIGH_DIR}/
    DESTINATION ${ENIGMA_INSTALL_DATADIR}/sleigh COMPONENT api
    FILES_MATCHING PATTERN "*.ldefs" PATTERN "*.pspec" PATTERN "*.cspec" PATTERN "*.sla")
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE ${CMAKE_CURRENT_SOURCE_DIR}/../NOTICE
    DESTINATION ${ENIGMA_INSTALL_DATADIR} COMPONENT api)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(ENIGMA_API_SAMPLE ${CMAKE_SOURCE_DIR}/tests/data/onefunc.elf)
    add_executable(enigma_test_api test/test_api.cpp)
    target_link_libraries(enigma_test_api PRIVATE Enigma::decompiler Threads::Threads)
    add_test(NAME enigma_test_api COMMAND enigma_test_api
        $<TARGET_FILE:enigma-decompile-one> ${ENIGMA_API_SAMPLE} ${ENIGMA_SLEIGH_DIR}
        ${CMAKE_CURRENT_BINARY_DIR}/test_api)
    # An installation, moved, used by a project that knows only find_package(Enigma)
    add_test(NAME enigma_test_api_install COMMAND ${CMAKE_COMMAND}
        -DBUILD=${CMAKE_BINARY_DIR} -DWORK=${CMAKE_CURRENT_BINARY_DIR}/test_install
        -DCONSUMER=${CMAKE_CURRENT_SOURCE_DIR}/test/consumer -DGENERATOR=${CMAKE_GENERATOR}
        -DCOMPILER=${CMAKE_CXX_COMPILER} -DNM=${CMAKE_NM} -DSAMPLE=${ENIGMA_API_SAMPLE}
        -P ${CMAKE_CURRENT_SOURCE_DIR}/test/install.cmake)
endif()
