set(MEOWSEC_TEST_SUITES
    test_json
    test_hash
    test_file_type
    test_mini_yara
    test_yara_scanner
    test_native_yara
    test_magic_engine
    test_archive_inspector
    test_pdf_inspector
    test_media_inspector
    test_format_integration
    test_pe_imports
    test_pe_metadata
    test_exiv2_provider
    test_logging
    test_custody_chain
    test_forensic_integrity
    test_schema_migration
    test_analyzer
    test_alternate_data_streams
    test_batch
    test_sqlite
    test_sqlite_api
    test_sqlite_integrity
    test_report_generator
    test_process_runner
    test_process_execution
    test_strings
    test_entropy
    test_pe_inspector
    test_carver
    test_qt_decision_logic
    test_cli_contract)

foreach(suite IN LISTS MEOWSEC_TEST_SUITES)
    add_executable(${suite} ${suite}.cpp)
    target_link_libraries(${suite} PRIVATE meowsec_core)
    target_include_directories(${suite} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    target_compile_definitions(${suite} PRIVATE
        MEOWSEC_TEST_RULES_DIR="${CMAKE_SOURCE_DIR}/resources/yara_rules"
        MEOWSEC_GOLDEN_DIR="${CMAKE_CURRENT_SOURCE_DIR}/golden"
        MEOWSEC_EXE_PATH="$<TARGET_FILE:meowsec>")
    set_target_properties(${suite} PROPERTIES FOLDER "MeowSec/Tests")
    add_test(NAME ${suite} COMMAND ${suite})
endforeach()

# The YARA rules are looked for next to the executable, exactly as in the
# installation. The test binaries therefore get their own copy of the rules,
# so that a test of the default lookup finds them there and not somewhere
# else.
foreach(suite IN LISTS MEOWSEC_TEST_SUITES)
    add_custom_command(TARGET ${suite} POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_directory
                "${CMAKE_SOURCE_DIR}/resources/yara_rules"
                "$<TARGET_FILE_DIR:${suite}>/resources/yara_rules"
        COMMENT "Copying the YARA rules next to ${suite}")
endforeach()

# The tests that use the native file type engine need the magic database; it
# is resolved relative to the executable, exactly as in the installation.
if(unofficial-libmagic_FOUND AND DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    set(MEOWSEC_TEST_MAGIC_DATABASE "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/share/libmagic/misc/magic.mgc")
    foreach(suite IN LISTS MEOWSEC_TEST_SUITES)
        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "$<TARGET_FILE_DIR:${suite}>/resources/magic"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${MEOWSEC_TEST_MAGIC_DATABASE}"
                    "$<TARGET_FILE_DIR:${suite}>/resources/magic/magic.mgc"
            COMMENT "Copying the magic database next to ${suite}")
    endforeach()
endif()

# The end to end tests execute meowsec.exe, so it has to exist first.
foreach(suite IN ITEMS test_process_runner test_process_execution test_cli_contract test_logging test_pe_metadata test_exiv2_provider test_media_inspector test_carver test_qt_decision_logic)
    add_dependencies(${suite} meowsec)
endforeach()

# The test of the working set reads the counters of the process.
target_link_libraries(test_strings PRIVATE psapi)

# The PE engine links pe-parse. Its runtime library has to lie next to the
# test executable, exactly as in the portable distribution.
if(pe-parse_FOUND AND DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    foreach(suite IN LISTS MEOWSEC_TEST_SUITES)
        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/pe-parse.dll"
                    "$<TARGET_FILE_DIR:${suite}>/pe-parse.dll"
            COMMENT "Copying pe-parse.dll next to ${suite}.exe")
    endforeach()
endif()

# The PDF engine drives the helper process, and the tests of the failure
# modes drive a substitute helper. Both live next to the test executable.
if(TARGET meowsec_pdf_helper)
    add_executable(fake_pdf_helper fake_pdf_helper.cpp)
    set_target_properties(fake_pdf_helper PROPERTIES FOLDER "MeowSec/Tests")
    add_dependencies(fake_pdf_helper meowsec_pdf_helper)

    foreach(suite IN ITEMS test_pdf_inspector test_format_integration test_pe_imports)
        add_dependencies(${suite} meowsec_pdf_helper)
        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "$<TARGET_FILE:meowsec_pdf_helper>"
                    "$<TARGET_FILE_DIR:${suite}>/$<TARGET_FILE_NAME:meowsec_pdf_helper>"
            COMMENT "Copying the PDF helper next to ${suite}.exe")

        # The helper needs the runtime libraries of QPDF next to it, exactly
        # as in the portable distribution.
        if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
            foreach(runtime IN ITEMS qpdf30.dll jpeg62.dll turbojpeg.dll zlib1.dll)
                set(runtimePath "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/${runtime}")
                if(EXISTS "${runtimePath}")
                    add_custom_command(TARGET ${suite} POST_BUILD
                        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                                "${runtimePath}"
                                "$<TARGET_FILE_DIR:${suite}>/${runtime}"
                        COMMENT "Copying ${runtime} next to ${suite}.exe")
                endif()
            endforeach()
        endif()

        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "$<TARGET_FILE:fake_pdf_helper>"
                    "$<TARGET_FILE_DIR:${suite}>/$<TARGET_FILE_NAME:fake_pdf_helper>"
            COMMENT "Copying the substitute PDF helper next to ${suite}.exe")
        add_dependencies(${suite} fake_pdf_helper)
    endforeach()
endif()

# The Exiv2 metadata helper and its substitute fake helper for testing
# timeouts, crashes, invalid JSON, oversized output, and missing DLLs.
if(TARGET meowsec_exiv2_helper)
    add_executable(fake_exiv2_helper fake_exiv2_helper.cpp)
    set_target_properties(fake_exiv2_helper PROPERTIES FOLDER "MeowSec/Tests")
    add_dependencies(fake_exiv2_helper meowsec_exiv2_helper)

    foreach(suite IN ITEMS test_exiv2_provider test_analyzer test_batch test_cli_contract)
        add_dependencies(${suite} meowsec_exiv2_helper)
        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "$<TARGET_FILE:meowsec_exiv2_helper>"
                    "$<TARGET_FILE_DIR:${suite}>/$<TARGET_FILE_NAME:meowsec_exiv2_helper>"
            COMMENT "Copying the Exiv2 helper next to ${suite}.exe")

        if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
            foreach(runtime IN ITEMS exiv2.dll libexpat.dll zlib1.dll)
                set(runtimePath "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/${runtime}")
                if(EXISTS "${runtimePath}")
                    add_custom_command(TARGET ${suite} POST_BUILD
                        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                                "${runtimePath}"
                                "$<TARGET_FILE_DIR:${suite}>/${runtime}"
                        COMMENT "Copying ${runtime} next to ${suite}.exe")
                endif()
            endforeach()
        endif()
    endforeach()

    add_dependencies(test_exiv2_provider fake_exiv2_helper)
    add_custom_command(TARGET test_exiv2_provider POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:fake_exiv2_helper>"
                "$<TARGET_FILE_DIR:test_exiv2_provider>/$<TARGET_FILE_NAME:fake_exiv2_helper>"
        COMMENT "Copying the substitute Exiv2 helper next to test_exiv2_provider.exe")
endif()

# The MediaInfo audio/video helper and its substitute fake helper for testing
# timeouts, crashes, invalid JSON, oversized output, working directory, and missing DLLs.
if(TARGET meowsec_media_helper)
    add_executable(fake_media_helper fake_media_helper.cpp)
    set_target_properties(fake_media_helper PROPERTIES FOLDER "MeowSec/Tests")
    add_dependencies(fake_media_helper meowsec_media_helper)

    foreach(suite IN ITEMS test_media_inspector test_format_integration test_cli_contract)
        add_dependencies(${suite} meowsec_media_helper)
        add_custom_command(TARGET ${suite} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "$<TARGET_FILE:meowsec_media_helper>"
                    "$<TARGET_FILE_DIR:${suite}>/$<TARGET_FILE_NAME:meowsec_media_helper>"
            COMMENT "Copying the MediaInfo helper next to ${suite}.exe")

        if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
            foreach(runtime IN ITEMS mediainfo.dll tinyxml2.dll zlib1.dll)
                set(runtimePath "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/${runtime}")
                if(EXISTS "${runtimePath}")
                    add_custom_command(TARGET ${suite} POST_BUILD
                        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                                "${runtimePath}"
                                "$<TARGET_FILE_DIR:${suite}>/${runtime}"
                        COMMENT "Copying ${runtime} next to ${suite}.exe")
                endif()
            endforeach()
        endif()
    endforeach()

    add_dependencies(test_media_inspector fake_media_helper)
    add_custom_command(TARGET test_media_inspector POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:fake_media_helper>"
                "$<TARGET_FILE_DIR:test_media_inspector>/$<TARGET_FILE_NAME:fake_media_helper>"
        COMMENT "Copying the substitute MediaInfo helper next to test_media_inspector.exe")
endif()
