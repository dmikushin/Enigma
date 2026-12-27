# Install the api component, move it, build test/consumer against it and run that.
file(REMOVE_RECURSE ${WORK})
file(MAKE_DIRECTORY ${WORK})
function(run)
    execute_process(COMMAND ${ARGN} RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT status EQUAL 0)
        message(FATAL_ERROR "${ARGN}: status ${status}\n${out}${err}")
    endif()
    set(out "${out}" PARENT_SCOPE)
endfunction()

run(${CMAKE_COMMAND} --install ${BUILD} --component api --prefix ${WORK}/installed)
file(RENAME ${WORK}/installed ${WORK}/moved)
run(${CMAKE_COMMAND} -S ${CONSUMER} -B ${WORK}/build -G ${GENERATOR}
    -DCMAKE_CXX_COMPILER=${COMPILER} -DCMAKE_PREFIX_PATH=${WORK}/moved)
run(${CMAKE_COMMAND} --build ${WORK}/build)
run(${WORK}/build/consumer ${SAMPLE} 402000)
if(NOT out MATCHES "scale" OR NOT out MATCHES "return ")
    message(FATAL_ERROR "the consumer printed:\n${out}")
endif()

# Without its own specifications the moved library would read those of the source tree.
file(GLOB_RECURSE slas ${WORK}/moved/share/enigma/sleigh/x86-64.sla)
list(LENGTH slas count)
if(NOT count EQUAL 1)
    message(FATAL_ERROR "the installation has ${count} files x86-64.sla")
endif()
# With them damaged it must fail: it does read them.
file(WRITE ${slas} "")
execute_process(COMMAND ${WORK}/build/consumer ${SAMPLE} 402000
    RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
if(NOT status STREQUAL "1" OR NOT out STREQUAL "" OR NOT err MATCHES "consumer: ")
    message(FATAL_ERROR "damaged specifications: status ${status}\n${out}${err}")
endif()

# The engine's symbols stay inside.
file(GLOB library ${WORK}/moved/lib*/libenigma_decompiler.so)
run(${NM} -DC --defined-only ${library})
if(NOT out MATCHES "enigma::Decompiler::decompile" OR out MATCHES " ghidra(_decompiler)?::")
    message(FATAL_ERROR "exported symbols:\n${out}")
endif()

# Nothing in the library can write to standard output: it refers to no such stream or function.
run(${NM} -DC --undefined-only ${library})
if(NOT out MATCHES "std::cerr" OR out MATCHES " (std::w?cout|stdout|_?_?printf(_chk)?|v?printf|puts|putchar|write)(@[^\n]*)?\n")
    message(FATAL_ERROR "streams the library refers to:\n${out}")
endif()
