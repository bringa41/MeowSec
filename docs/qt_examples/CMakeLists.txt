# A minimal Qt 6 project with the MeowSec integration examples.
#
# The examples are console programs: they show the QProcess integration
# without a user interface, so that they can be read in one screen. A GUI
# uses the same wrapper (meowsec_client.h) and the same rules.
#
# Build (with a Qt 6 installation):
#   cmake -S . -B build -G "Visual Studio 17 2022" -A x64
#   cmake --build build --config Release
#
# The backend is found relative to the executable of the example. Copy the
# portable release folder (meowsec.exe, all three helper executables, all 20
# runtime DLLs, and resources/) into the same directory, or pass
# -DMEOWSEC_WITH_BACKEND=ON -DMEOWSEC_BACKEND_DIR=<path to dist/MeowSec-Release>.

cmake_minimum_required(VERSION 3.24)
project(meowsec_qt_examples LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_AUTOMOC ON)

find_package(Qt6 REQUIRED COMPONENTS Core)

set(MEOWSEC_EXAMPLES
    example_01_launch
    example_02_analyze
    example_03_batch
    example_04_defensive_parsing
    example_05_error_handling
    example_06_format_inspection
    example_07_async_batch
    example_08_content_analysis
    example_09_pe_inspection
    example_10_carving)

foreach(example IN LISTS MEOWSEC_EXAMPLES)
    add_executable(${example} ${example}.cpp)
    target_link_libraries(${example} PRIVATE Qt6::Core)
    target_include_directories(${example} PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
    set_target_properties(${example} PROPERTIES FOLDER "MeowSec/Examples")
endforeach()

# The examples look for meowsec.exe next to their own executable. The
# backend of the project is copied there for a test run; a real application
# ships the full portable folder (meowsec.exe, helper executables, DLLs, and
# resources/) next to the GUI.
option(MEOWSEC_WITH_BACKEND "Copy the portable backend folder next to the examples" OFF)
if(MEOWSEC_WITH_BACKEND AND DEFINED MEOWSEC_BACKEND_DIR)
    file(GLOB MEOWSEC_BACKEND_DLLS "${MEOWSEC_BACKEND_DIR}/*.dll")
    foreach(example IN LISTS MEOWSEC_EXAMPLES)
        foreach(bin IN ITEMS meowsec.exe meowsec_pdf_helper.exe meowsec_exiv2_helper.exe meowsec_media_helper.exe)
            if(EXISTS "${MEOWSEC_BACKEND_DIR}/${bin}")
                add_custom_command(TARGET ${example} POST_BUILD
                    COMMAND ${CMAKE_COMMAND} -E copy_if_different
                            "${MEOWSEC_BACKEND_DIR}/${bin}"
                            "$<TARGET_FILE_DIR:${example}>/${bin}"
                    COMMENT "Copying ${bin} next to ${example}.exe")
            endif()
        endforeach()
        foreach(dll IN LISTS MEOWSEC_BACKEND_DLLS)
            get_filename_component(dll_name "${dll}" NAME)
            add_custom_command(TARGET ${example} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_if_different
                        "${dll}"
                        "$<TARGET_FILE_DIR:${example}>/${dll_name}"
                COMMENT "Copying ${dll_name} next to ${example}.exe")
        endforeach()
        if(EXISTS "${MEOWSEC_BACKEND_DIR}/resources")
            add_custom_command(TARGET ${example} POST_BUILD
                COMMAND ${CMAKE_COMMAND} -E copy_directory
                        "${MEOWSEC_BACKEND_DIR}/resources"
                        "$<TARGET_FILE_DIR:${example}>/resources"
                COMMENT "Copying resources/ next to ${example}.exe")
        endif()
    endforeach()
endif()
