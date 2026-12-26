# A cut-off .sla file makes the decompiler throw DecoderError, which is not a
# std::exception. The driver must report it and exit 1, not abort.
#
#     cmake -DDRIVER=... -DNM=... -DELF=... -DSPECS=.../sleigh/x86 -DWORK=... -P damaged_specs.cmake
execute_process(COMMAND ${NM} ${ELF} OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
if(NOT symbols MATCHES "([0-9a-fA-F]+) T requested_function")
    message(FATAL_ERROR "no requested_function in ${ELF}\n${symbols}")
endif()
set(address ${CMAKE_MATCH_1})

file(REMOVE_RECURSE ${WORK})
file(COPY ${SPECS} DESTINATION ${WORK})
# Cut before the symbols are named, and while they are being filled in.
foreach(size 1000 100000)
    execute_process(COMMAND head -c ${size} ${SPECS}/x86-64.sla
        OUTPUT_FILE ${WORK}/x86/x86-64.sla COMMAND_ERROR_IS_FATAL ANY)
    execute_process(COMMAND ${CMAKE_COMMAND} -E env ENIGMA_SLEIGH_DIR=${WORK} ${DRIVER} ${ELF} ${address}
        RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT status STREQUAL "1" OR NOT out STREQUAL "" OR NOT err MATCHES "enigma-decompile-one: .*specification files")
        message(FATAL_ERROR "${size} bytes: status ${status}, expected 1 and a message\n${out}${err}")
    endif()
endforeach()
