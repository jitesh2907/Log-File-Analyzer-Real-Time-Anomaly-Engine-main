cmake_minimum_required(VERSION 3.20)
project(LogAnomalyEngine VERSION 1.0.0 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

option(ENABLE_NATIVE_SIMD "Enable -march=native or AVX2 on x86_64" ON)

find_package(SQLite3 REQUIRED)
find_path(ZSTD_INCLUDE_DIR zstd.h HINTS "C:/msys64/ucrt64/include" REQUIRED)
find_library(ZSTD_LIBRARY NAMES zstd libzstd HINTS "C:/msys64/ucrt64/lib" REQUIRED)

add_library(log_engine_core STATIC
    src/mapped_file.cpp
    src/drain.cpp
    src/log_record.cpp
    src/anomaly_detector.cpp
    src/pii_redactor.cpp
    src/roaring_bitmap.cpp
    src/inverted_index.cpp
    src/trace_index.cpp
    src/blackbox_buffer.cpp
    src/incident_store.cpp
    src/hdr_histogram.cpp
    src/root_cause.cpp
    src/sigma_ids.cpp
    src/tiered_storage.cpp
    src/live_tailer.cpp
    src/pipe_query.cpp
    src/chaos_replay.cpp
    src/web_ui.cpp
    src/pipeline.cpp
)

target_include_directories(log_engine_core
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
        ${ZSTD_INCLUDE_DIR}
)

if(MSVC)
    target_compile_options(log_engine_core PRIVATE /W4 /O2)
    if(ENABLE_NATIVE_SIMD)
        target_compile_options(log_engine_core PUBLIC /arch:AVX2)
    endif()
else()
    target_compile_options(log_engine_core PRIVATE -Wall -Wextra -Wpedantic)
    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        target_compile_options(log_engine_core PRIVATE -O3)
    endif()
    if(ENABLE_NATIVE_SIMD AND (CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|amd64"))
        target_compile_options(log_engine_core PUBLIC -mavx2 -msse4.2)
    endif()
endif()

if(WIN32)
    target_link_libraries(log_engine_core PUBLIC SQLite3::SQLite3 ${ZSTD_LIBRARY} psapi ws2_32)
else()
    find_package(Threads REQUIRED)
    target_link_libraries(log_engine_core PUBLIC SQLite3::SQLite3 ${ZSTD_LIBRARY} Threads::Threads)
endif()

add_executable(log_analyzer src/main.cpp)
target_link_libraries(log_analyzer PRIVATE log_engine_core)
if(NOT MSVC)
    target_compile_options(log_analyzer PRIVATE -Wall -Wextra -Wpedantic)
    if(CMAKE_BUILD_TYPE STREQUAL "Release")
        target_compile_options(log_analyzer PRIVATE -O3)
    endif()
endif()

enable_testing()
add_executable(log_engine_tests tests/test_main.cpp)
target_link_libraries(log_engine_tests PRIVATE log_engine_core)
if(NOT MSVC)
    target_compile_options(log_engine_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME LogEngineTests COMMAND log_engine_tests)
