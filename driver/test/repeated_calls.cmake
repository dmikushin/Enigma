# One process that decompiles all functions of ELFS twice agrees with one
# driver process per function. See repeated_calls.cpp.
#
#     cmake -DDRIVER=... -DREPEATED=... -DNM=... -DELFS=a.elf,b.elf -DWORK=... -P repeated_calls.cmake
file(REMOVE_RECURSE ${WORK})
file(MAKE_DIRECTORY ${WORK})
string(REPLACE "," ";" ELFS "${ELFS}")
set(functions)
set(count 0)
foreach(elf ${ELFS})
    execute_process(COMMAND ${NM} ${elf} OUTPUT_VARIABLE symbols COMMAND_ERROR_IS_FATAL ANY)
    string(REGEX MATCHALL "[0-9a-fA-F]+ T " symbols "${symbols}")
    foreach(symbol ${symbols})
        string(REPLACE " T " "" address "${symbol}")
        list(APPEND functions ${elf} ${address})
        execute_process(COMMAND ${DRIVER} ${elf} ${address}
            OUTPUT_FILE ${WORK}/driver-${count}.c ERROR_VARIABLE err RESULT_VARIABLE status)
        if(NOT status EQUAL 0)
            message(FATAL_ERROR "driver ${elf} ${address}: status ${status}\n${err}")
        endif()
        math(EXPR count "${count} + 1")
    endforeach()
endforeach()
if(count LESS 20)
    message(FATAL_ERROR "only ${count} functions, 20 are wanted")
endif()

list(GET ELFS 0 elf)
execute_process(COMMAND head -c 600 ${elf} OUTPUT_FILE ${WORK}/damaged.elf COMMAND_ERROR_IS_FATAL ANY)
execute_process(COMMAND ${REPEATED} ${WORK}/damaged.elf ${WORK} ${functions}
    RESULT_VARIABLE status ERROR_VARIABLE err)
if(NOT status EQUAL 0)
    message(FATAL_ERROR "status ${status}\n${err}")
endif()
math(EXPR last "${count} - 1")
foreach(i RANGE ${last})
    execute_process(COMMAND ${CMAKE_COMMAND} -E compare_files ${WORK}/${i}.c ${WORK}/driver-${i}.c
        RESULT_VARIABLE differs)
    if(differs)
        message(FATAL_ERROR "${WORK}/${i}.c is not what the driver prints (driver-${i}.c)")
    endif()
endforeach()
message(STATUS "${count} functions agree")
