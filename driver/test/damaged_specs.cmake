# With a damaged .sla file the driver must exit 1 and say why; it must not crash.
#
#     cmake -DDRIVER=... -DNM=... -DELF=... -DSPECS=.../sleigh/x86 -DWORK=... -P damaged_specs.cmake
execute_process(COMMAND ${NM} ${ELF} OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
if(NOT symbols MATCHES "([0-9a-fA-F]+) T requested_function")
    message(FATAL_ERROR "no requested_function in ${ELF}\n${symbols}")
endif()
set(address ${CMAKE_MATCH_1})

file(REMOVE_RECURSE ${WORK})
file(COPY ${SPECS} DESTINATION ${WORK})
function(refuse what reason)
    execute_process(COMMAND ${CMAKE_COMMAND} -E env ENIGMA_SLEIGH_DIR=${WORK} ${DRIVER} ${ELF} ${address}
        RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT status STREQUAL "1" OR NOT out STREQUAL "" OR NOT err MATCHES "enigma-decompile-one: " OR NOT err MATCHES "${reason}")
        message(FATAL_ERROR "${what}: status ${status}, expected 1 and '${reason}'\n${out}${err}")
    endif()
endfunction()

# At 400000 bytes the decoder used to follow a symbol id that had not been read; without its last byte
# the file lacks only a part of the checksum.
file(SIZE ${SPECS}/x86-64.sla whole)
math(EXPR almost "${whole} - 1")
foreach(size 1000 100000 400000 450000 ${almost})
    execute_process(COMMAND head -c ${size} ${SPECS}/x86-64.sla
        OUTPUT_FILE ${WORK}/x86/x86-64.sla COMMAND_ERROR_IS_FATAL ANY)
    refuse("${size} bytes" "The .sla file is cut off")
endforeach()

# A complete file without contents: the decoder throws DecoderError, which is not a std::exception.
configure_file(${CMAKE_CURRENT_LIST_DIR}/empty.sla ${WORK}/x86/x86-64.sla COPYONLY)
refuse("empty.sla" "cannot read its specification files")
