# cmake --install BUILD --component driver
#
# The driver, its library (../api installs it), the specification files the engine reads at run time (the .sinc and
# .slaspec sources are needed only to compile .sla files), and the licence.
install(TARGETS enigma-decompile-one
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR} COMPONENT driver)
install(DIRECTORY ${ENIGMA_SLEIGH_DIR}/
    DESTINATION ${ENIGMA_INSTALL_DATADIR}/sleigh COMPONENT driver
    FILES_MATCHING PATTERN "*.ldefs" PATTERN "*.pspec" PATTERN "*.cspec" PATTERN "*.sla")
install(FILES ${CMAKE_CURRENT_SOURCE_DIR}/../LICENSE ${CMAKE_CURRENT_SOURCE_DIR}/../NOTICE
    ${CMAKE_CURRENT_SOURCE_DIR}/PINNED_COMMIT
    DESTINATION ${ENIGMA_INSTALL_DATADIR} COMPONENT driver)
