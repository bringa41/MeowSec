cmake_minimum_required(VERSION 3.24)

project(MeowSec
    VERSION 0.1.0
    DESCRIPTION "Digital Forensics & File Analysis"
    LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 23)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT MSVC)
    message(FATAL_ERROR "MeowSec targets Windows 11 with MSVC x64.")
endif()

if(CMAKE_CXX_COMPILER_VERSION VERSION_LESS 19.36)
    message(FATAL_ERROR "MSVC 19.36 or newer is required for the C++23 features used by MeowSec "
                        "(found ${CMAKE_CXX_COMPILER_VERSION}).")
endif()

option(MEOWSEC_BUILD_TESTS "Build the MeowSec test suite" ON)

# ---------------------------------------------------------------------------
# Dependencies (vcpkg manifest)
# ---------------------------------------------------------------------------
# The pinned dependencies are declared in vcpkg.json and are installed by the
# vcpkg toolchain. The toolchain file has to be passed on the first configure
# run:
#
#   cmake -S . -B build -G "Visual Studio 17 2022" -A x64 ^
#         -DCMAKE_TOOLCHAIN_FILE=C:/vcpkg/scripts/buildsystems/vcpkg.cmake
#
find_package(unofficial-sqlite3 CONFIG REQUIRED)
find_package(nlohmann_json CONFIG REQUIRED)
message(STATUS "MeowSec: SQLite3 and nlohmann/json from the vcpkg manifest "
               "(vcpkg_installed/${VCPKG_TARGET_TRIPLET})")

# ---------------------------------------------------------------------------
# Warning / hardening settings
# ---------------------------------------------------------------------------
if(MSVC)
    add_compile_options(/W4 /permissive- /Zc:__cplusplus /utf-8 /EHsc)
    add_compile_definitions(
        UNICODE _UNICODE
        WIN32_LEAN_AND_MEAN
        NOMINMAX
        _CRT_SECURE_NO_WARNINGS)
    add_link_options(/DYNAMICBASE /NXCOMPAT)
endif()

# ---------------------------------------------------------------------------
# Core library
# ---------------------------------------------------------------------------
set(MEOWSEC_SOURCES
    src/core/text.cpp
    src/core/models.cpp
    src/core/logging.cpp
    src/core/timeline.cpp
    src/core/manifest.cpp
    src/core/custody.cpp
    src/core/verifier.cpp
    src/core/file_analyzer.cpp
    src/core/batch_scanner.cpp
    src/core/dependency_registry.cpp
    src/core/duplicate_finder.cpp
    src/analyzers/hash_calculator.cpp
    src/analyzers/file_type_detector.cpp
    src/analyzers/magic_engine.cpp
    src/analyzers/pe_metadata.cpp
    src/analyzers/archive_inspector.cpp
    src/analyzers/pdf_inspector.cpp
    src/analyzers/media_inspector.cpp
    src/core/format_inspector.cpp
    src/core/content_inspector.cpp
    src/core/carver.cpp
    src/analyzers/strings.cpp
    src/analyzers/entropy.cpp
    src/analyzers/pe_inspector.cpp
    src/analyzers/ram_inspector.cpp
    src/detection/threat_detector.cpp
    src/detection/builtin_rules.cpp
    src/detection/mini_yara.cpp
    src/detection/yara_scanner.cpp
    src/detection/native_yara.cpp
    src/metadata/metadata_extractor.cpp
    src/metadata/exiftool_provider.cpp
    src/metadata/exiv2_provider.cpp
    src/metadata/builtin_metadata.cpp
    src/reporting/report_generator.cpp
    src/database/sqlite_api.cpp
    src/database/history_repository.cpp
    src/platform/win_utils.cpp
    src/platform/process_runner.cpp
    src/platform/pe_imports.cpp
    src/json/json.cpp)

add_library(meowsec_core STATIC ${MEOWSEC_SOURCES})
target_include_directories(meowsec_core PUBLIC include PRIVATE src)
target_link_libraries(meowsec_core PUBLIC bcrypt advapi32 psapi unofficial::sqlite3::sqlite3
                                          nlohmann_json::nlohmann_json)
set_target_properties(meowsec_core PROPERTIES FOLDER "MeowSec")

# ---------------------------------------------------------------------------
# The native YARA engine
#
# The vcpkg port "yara" builds libyara as a static library, so no YARA DLL
# has to be deployed. It links OpenSSL; the OpenSSL runtime is copied next
# to the executable below. Without libyara the built-in engine (a reduced
# subset of the YARA language) is used and the report says so.
# ---------------------------------------------------------------------------
find_package(unofficial-libyara CONFIG QUIET)
if(unofficial-libyara_FOUND)
    target_link_libraries(meowsec_core PUBLIC unofficial::libyara::libyara)
    target_compile_definitions(meowsec_core PUBLIC MEOWSEC_WITH_YARA=1)
    message(STATUS "MeowSec: the native YARA engine (libyara) is enabled.")
else()
    message(STATUS "MeowSec: libyara was not found, the built-in engine is used.")
endif()

# ---------------------------------------------------------------------------
# The native file type engine
#
# libmagic is BSD-2-Clause (ADR-0015), the port builds a shared library.
# The magic database belongs to the installation: it is copied next to the
# executable and resolved relative to it, never from the current working
# directory and never from a globally installed database.
# ---------------------------------------------------------------------------
find_package(unofficial-libmagic CONFIG QUIET)
if(unofficial-libmagic_FOUND)
    target_link_libraries(meowsec_core PUBLIC unofficial::libmagic::libmagic)
    target_compile_definitions(meowsec_core PUBLIC MEOWSEC_WITH_LIBMAGIC=1)
    message(STATUS "MeowSec: the native file type engine (libmagic) is enabled.")
else()
    message(STATUS "MeowSec: libmagic was not found, the built-in signature table is used.")
endif()

# ---------------------------------------------------------------------------
# The archive engine
#
# libarchive is BSD-2-Clause, so it can be linked into the MIT binary. The
# port does not provide a CMake config package, the CMake find module of the
# distribution is used together with the vcpkg wrapper, which adds the
# compression libraries that libarchive was built against.
#
# The engine only reads the entry directory of an archive. It never extracts,
# never writes and never executes anything.
# ---------------------------------------------------------------------------
find_package(LibArchive QUIET)
if(LibArchive_FOUND)
    target_link_libraries(meowsec_core PUBLIC LibArchive::LibArchive)
    target_compile_definitions(meowsec_core PUBLIC MEOWSEC_WITH_LIBARCHIVE=1)
    message(STATUS "MeowSec: the archive engine (libarchive) is enabled.")
else()
    message(STATUS "MeowSec: libarchive was not found, archives are not inspected.")
endif()

# ---------------------------------------------------------------------------
# The PE engine
#
# pe-parse is MIT (the licence of the binary stays MIT) and it has no runtime
# dependency of its own. The library is optional: without it the build
# compiles and the PE inspection reports "tool-unavailable" - the values of
# the built-in reader are still reported as a fallback.
#
# The version is the version of the vcpkg port. The port does not ship a
# CMake version file, so the version is pinned here.
# ---------------------------------------------------------------------------
find_package(pe-parse CONFIG QUIET)
if(pe-parse_FOUND)
    target_link_libraries(meowsec_core PUBLIC pe-parse::pe-parse)
    target_compile_definitions(meowsec_core PUBLIC
        MEOWSEC_WITH_PE_PARSE=1
        MEOWSEC_PE_PARSE_VERSION="2.1.1")
    message(STATUS "MeowSec: the PE engine (pe-parse 2.1.1) is enabled.")
else()
    message(STATUS "MeowSec: pe-parse was not found, PE files are not inspected deeply.")
endif()

# ---------------------------------------------------------------------------
# The PDF engine
#
# QPDF is Apache-2.0 (dual Apache-2.0/MIT), so it could be linked into the
# MIT binary. It is not: it is linked into a small helper process instead, for
# security containment. A parser bug or an endless loop of the PDF parser then
# cannot affect the analysis, and the work can be stopped after a hard time
# limit. The helper reads one document, writes one JSON document to stdout and
# never writes, renders or executes anything.
# ---------------------------------------------------------------------------
find_package(qpdf CONFIG QUIET)
if(qpdf_FOUND)
    add_executable(meowsec_pdf_helper src/tools/pdf_helper/main.cpp)
    target_link_libraries(meowsec_pdf_helper PRIVATE qpdf::libqpdf nlohmann_json::nlohmann_json)
    target_compile_definitions(meowsec_pdf_helper PRIVATE
        MEOWSEC_QPDF_VERSION="${qpdf_VERSION}")
    set_target_properties(meowsec_pdf_helper PROPERTIES FOLDER "MeowSec")
    target_compile_definitions(meowsec_core PUBLIC MEOWSEC_WITH_QPDF=1)
    # The engine needs the version of the helper.
    target_compile_definitions(meowsec_core PUBLIC MEOWSEC_QPDF_VERSION="${qpdf_VERSION}")
    message(STATUS "MeowSec: the PDF engine (QPDF ${qpdf_VERSION}) is enabled "
                   "(the helper process meowsec_pdf_helper.exe is built).")
else()
    message(STATUS "MeowSec: QPDF was not found, PDF documents are not inspected.")
endif()

# ---------------------------------------------------------------------------
# The Exiv2 image metadata helper (phase M13)
#
# Exiv2 0.28.9 is GPL-2.0-or-later and comes from the scoped overlay port in
# third_party/ports/exiv2 (with EXIV2_ENABLE_FILESYSTEM_ACCESS=OFF, CURL=OFF,
# WEBREADY=OFF). It is NEVER linked into meowsec_core or meowsec.exe: it runs
# in a dedicated helper process (meowsec_exiv2_helper.exe) for both licensing
# separation and security containment (M10.1 decisions R-3, R-4, R-5).
# ---------------------------------------------------------------------------
find_package(exiv2 CONFIG QUIET)
if(exiv2_FOUND)
    add_executable(meowsec_exiv2_helper src/tools/exiv2_helper/main.cpp)
    target_link_libraries(meowsec_exiv2_helper PRIVATE Exiv2::exiv2lib nlohmann_json::nlohmann_json)
    target_compile_definitions(meowsec_exiv2_helper PRIVATE
        MEOWSEC_EXIV2_VERSION="${exiv2_VERSION}")
    set_target_properties(meowsec_exiv2_helper PROPERTIES FOLDER "MeowSec")
    target_compile_definitions(meowsec_core PUBLIC
        MEOWSEC_WITH_EXIV2=1
        MEOWSEC_EXIV2_VERSION="${exiv2_VERSION}")
    message(STATUS "MeowSec: the Exiv2 image metadata engine (Exiv2 ${exiv2_VERSION}) is enabled "
                   "(the helper process meowsec_exiv2_helper.exe is built; meowsec.exe does not link Exiv2).")
else()
    message(STATUS "MeowSec: Exiv2 was not found, image metadata uses ExifTool or the built-in reader.")
endif()

# ---------------------------------------------------------------------------
# The MediaInfo audio/video format helper (phase M14)
#
# MediaInfoLib 26.1 (v26.01, BSD-2-Clause, curl disabled) is linked ONLY into
# meowsec_media_helper.exe, never into meowsec_core or meowsec.exe. It runs
# as an isolated helper with bounded 64 KiB buffer streaming (16 MiB read
# budget, 64 seeks max), a 10 s timeout, a 4 MiB output cap, and a controlled
# working directory.
# ---------------------------------------------------------------------------
find_package(MediaInfoLib CONFIG QUIET)
if(MediaInfoLib_FOUND)
    add_executable(meowsec_media_helper src/tools/media_helper/main.cpp)
    target_link_libraries(meowsec_media_helper PRIVATE mediainfo nlohmann_json::nlohmann_json)
    target_compile_definitions(meowsec_media_helper PRIVATE
        MEOWSEC_MEDIAINFO_VERSION="26.01")
    set_target_properties(meowsec_media_helper PROPERTIES FOLDER "MeowSec")
    target_compile_definitions(meowsec_core PUBLIC
        MEOWSEC_WITH_MEDIAINFO=1
        MEOWSEC_MEDIAINFO_VERSION="26.01")
    message(STATUS "MeowSec: the MediaInfo engine (MediaInfoLib 26.01) is enabled "
                   "(the helper process meowsec_media_helper.exe is built; meowsec.exe does not link MediaInfoLib).")
else()
    message(STATUS "MeowSec: MediaInfoLib was not found, audio and video containers are not inspected.")
endif()

# ---------------------------------------------------------------------------
# The logging
#
# spdlog is used in the header only variant: the deployment of the portable
# folder does not grow by a runtime library, and the format library of the
# C++ standard (std::format) is used.
# ---------------------------------------------------------------------------
find_package(spdlog CONFIG QUIET)
if(spdlog_FOUND)
    target_link_libraries(meowsec_core PUBLIC spdlog::spdlog_header_only)
    message(STATUS "MeowSec: the logging (spdlog, header only) is enabled.")
else()
    message(STATUS "MeowSec: spdlog was not found, the log calls do nothing.")
endif()

# The YARA rules are located relative to the executable at runtime. There is
# deliberately no compiled in path: a path of the build machine would end up
# in the released binary, and it would only work on the machine that built
# the package. A package without a rule directory loads no rules and says so
# in the report.
target_compile_definitions(meowsec_core PRIVATE
    MEOWSEC_VERSION_STRING="${PROJECT_VERSION}")

# ---------------------------------------------------------------------------
# Command line front end
# ---------------------------------------------------------------------------
add_executable(meowsec src/cli/main.cpp src/cli/cli_options.cpp)
target_link_libraries(meowsec PRIVATE meowsec_core)
set_target_properties(meowsec PROPERTIES FOLDER "MeowSec")

# The runtime looks for the rules next to the executable first; the copy makes
# the build tree behave like the installed layout.
add_custom_command(TARGET meowsec POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/resources/yara_rules"
            "$<TARGET_FILE_DIR:meowsec>/resources/yara_rules"
    COMMENT "Copying the YARA rules next to meowsec.exe")

# The portable distribution needs the SQLite runtime next to the executable.
# CMake copies the DLL of the imported shared library into the output
# directory, the explicit copy makes the portable folder deterministic.
add_custom_command(TARGET meowsec POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "$<TARGET_FILE:unofficial::sqlite3::sqlite3>"
            "$<TARGET_FILE_DIR:meowsec>/$<TARGET_FILE_NAME:unofficial::sqlite3::sqlite3>"
    COMMENT "Copying the SQLite runtime next to meowsec.exe")

# The PDF helper belongs to the portable distribution: it lies next to
# meowsec.exe, where the engine finds it.
if(TARGET meowsec_pdf_helper)
    add_dependencies(meowsec meowsec_pdf_helper)
    add_custom_command(TARGET meowsec POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:meowsec_pdf_helper>"
                "$<TARGET_FILE_DIR:meowsec>/$<TARGET_FILE_NAME:meowsec_pdf_helper>"
        COMMENT "Copying the PDF helper next to meowsec.exe")
endif()

if(TARGET meowsec_exiv2_helper)
    add_dependencies(meowsec meowsec_exiv2_helper)
    add_custom_command(TARGET meowsec POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:meowsec_exiv2_helper>"
                "$<TARGET_FILE_DIR:meowsec>/$<TARGET_FILE_NAME:meowsec_exiv2_helper>"
        COMMENT "Copying the Exiv2 helper next to meowsec.exe")
endif()

if(TARGET meowsec_media_helper)
    add_dependencies(meowsec meowsec_media_helper)
    add_custom_command(TARGET meowsec POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
                "$<TARGET_FILE:meowsec_media_helper>"
                "$<TARGET_FILE_DIR:meowsec>/$<TARGET_FILE_NAME:meowsec_media_helper>"
        COMMENT "Copying the MediaInfo helper next to meowsec.exe")
endif()

# The magic database is part of the installation. It is copied next to the
# executable; the tool resolves it relative to the executable.
if(unofficial-libmagic_FOUND AND DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    set(MEOWSEC_MAGIC_DATABASE "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/share/libmagic/misc/magic.mgc")
    if(EXISTS "${MEOWSEC_MAGIC_DATABASE}")
        add_custom_command(TARGET meowsec POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E make_directory
                    "$<TARGET_FILE_DIR:meowsec>/resources/magic"
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${MEOWSEC_MAGIC_DATABASE}"
                    "$<TARGET_FILE_DIR:meowsec>/resources/magic/magic.mgc"
            COMMENT "Copying the magic database next to meowsec.exe")
        message(STATUS "MeowSec: the magic database is deployed next to the executable.")
    else()
        message(WARNING "MeowSec: the magic database was not found at ${MEOWSEC_MAGIC_DATABASE}.")
    endif()
endif()

# The portable distribution contains every runtime library of the build. The
# native YARA engine brings the OpenSSL runtime with it.
if(DEFINED VCPKG_INSTALLED_DIR AND DEFINED VCPKG_TARGET_TRIPLET)
    file(GLOB MEOWSEC_RUNTIME_DLLS "${VCPKG_INSTALLED_DIR}/${VCPKG_TARGET_TRIPLET}/bin/*.dll")
    set(MEOWSEC_DEPLOYED_DLLS "")
    foreach(runtimeDll IN LISTS MEOWSEC_RUNTIME_DLLS)
        get_filename_component(runtimeDllName "${runtimeDll}" NAME)
        # The legacy provider of OpenSSL is not needed: MD5, SHA-1 and SHA-256
        # belong to the default provider. getopt.dll belongs to the command
        # line tool of libmagic, spdlog.dll to the library variant of spdlog
        # (the header only variant is used).
        if(runtimeDllName STREQUAL "legacy.dll" OR runtimeDllName STREQUAL "getopt.dll" OR
           runtimeDllName STREQUAL "spdlog.dll")
            continue()
        endif()
        add_custom_command(TARGET meowsec POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E copy_if_different
                    "${runtimeDll}" "$<TARGET_FILE_DIR:meowsec>/${runtimeDllName}"
            COMMENT "Copying ${runtimeDllName} next to meowsec.exe")
        list(APPEND MEOWSEC_DEPLOYED_DLLS "${runtimeDllName}")
    endforeach()
    list(LENGTH MEOWSEC_DEPLOYED_DLLS MEOWSEC_RUNTIME_DLL_COUNT)
    message(STATUS "MeowSec: ${MEOWSEC_RUNTIME_DLL_COUNT} runtime libraries are deployed next to the executable: ${MEOWSEC_DEPLOYED_DLLS}")
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(MEOWSEC_BUILD_TESTS)
    enable_testing()
    add_subdirectory(tests)
endif()

# ---------------------------------------------------------------------------
# Install
# ---------------------------------------------------------------------------
install(TARGETS meowsec RUNTIME DESTINATION bin)
if(TARGET meowsec_pdf_helper)
    install(TARGETS meowsec_pdf_helper RUNTIME DESTINATION bin)
endif()
if(TARGET meowsec_exiv2_helper)
    install(TARGETS meowsec_exiv2_helper RUNTIME DESTINATION bin)
endif()
if(TARGET meowsec_media_helper)
    install(TARGETS meowsec_media_helper RUNTIME DESTINATION bin)
endif()
install(DIRECTORY resources/yara_rules DESTINATION bin/resources)
# The portable distribution contains the SQLite runtime next to the tool.
install(FILES "$<TARGET_FILE:unofficial::sqlite3::sqlite3>" DESTINATION bin)
install(FILES README.md LICENSES.md AGENTS.md DESTINATION .)
