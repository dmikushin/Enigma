# The driver's contract: the C of the requested function, and only it, on
# standard output; on failure nothing there and a reason on standard error.
#
#     cmake -DDRIVER=... -DNM=... -DELF=... -P driver.cmake
function(run expected_status)
    execute_process(COMMAND ${DRIVER} ${ARGN}
        RESULT_VARIABLE status OUTPUT_VARIABLE out ERROR_VARIABLE err)
    if(NOT status EQUAL expected_status)
        message(FATAL_ERROR "driver ${ARGN}: status ${status}, expected ${expected_status}\n${out}${err}")
    endif()
    if(expected_status AND (NOT out STREQUAL "" OR err STREQUAL ""))
        message(FATAL_ERROR "driver ${ARGN}: a failure must print only to standard error\n${out}")
    endif()
    set(out "${out}" PARENT_SCOPE)
endfunction()

execute_process(COMMAND ${NM} ${ELF} OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
if(NOT symbols MATCHES "([0-9a-fA-F]+) T requested_function")
    message(FATAL_ERROR "no requested_function in ${ELF}\n${symbols}")
endif()
set(address ${CMAKE_MATCH_1})

run(0 ${ELF} ${address})
foreach(wanted "requested_function" "\n{\n" "\n}\n" " < " " & " "return ")
    if(NOT out MATCHES "${wanted}")
        message(FATAL_ERROR "the output lacks '${wanted}':\n${out}")
    endif()
endforeach()
# Another function, engine messages, or markup.
foreach(unwanted "other_function" "\\[INFO\\]" "&lt;" "&amp;" "<syntax")
    if(out MATCHES "${unwanted}")
        message(FATAL_ERROR "the output contains '${unwanted}':\n${out}")
    endif()
endforeach()

run(2)
run(2 ${ELF} notanumber)
run(1 ${ELF} 0)
run(1 ${ELF} 7fffffff0000)
run(1 ${CMAKE_CURRENT_LIST_FILE} 0)

# Truncated file: the headers now describe more than the file holds.
execute_process(COMMAND head -c 600 ${ELF} OUTPUT_FILE ${ELF}.truncated)
run(1 ${ELF}.truncated ${address})
