cmake_minimum_required(VERSION 3.16)

project(x3tRPC
    VERSION 1.0.0
    DESCRIPTION "High-performance cross-platform transport and RPC framework"
    LANGUAGES C CXX
)

# ==============================================================================
# Build Options
# ==============================================================================

option(X3TRPC_BUILD_TESTS          "Build x3tlib, transport, RPC, and C++ test suites" ON)
option(X3TRPC_BUILD_CLI            "Build standalone x3trpc_server and x3trpc_client executables" ON)
option(X3TRPC_BUILD_EXAMPLES       "Build transport layer example executables" ON)
option(X3TRPC_BUILD_CPP            "Build C++17 wrapper interface and C++ tests" ON)
option(X3TRPC_RUN_PERF_TEST        "Register long-running test_rpc_perf benchmark in CTest" OFF)
option(X3TRPC_ENABLE_ASAN          "Enable AddressSanitizer and UndefinedBehaviorSanitizer (GCC/Clang)" OFF)
option(X3TRPC_WARNINGS_AS_ERRORS   "Treat compiler warnings as errors (/WX or -Werror)" ON)

# ==============================================================================
# Global Standards & Output Layout
# ==============================================================================

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(WIN32)
    set(VCPKG_APPLOCAL_DEPS OFF CACHE BOOL "Disable vcpkg applocal.ps1 hook" FORCE)
endif()

set(CMAKE_ARCHIVE_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/lib")
set(CMAKE_RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")

if(X3TRPC_BUILD_TESTS)
    include(CTest)
    enable_testing()
endif()

find_package(Threads REQUIRED)

# ==============================================================================
# Shared Compile Options Target (Internal)
# ==============================================================================

add_library(x3t_compile_options INTERFACE)

if(MSVC)
    target_compile_options(x3t_compile_options INTERFACE
        /W4
        $<$<BOOL:${X3TRPC_WARNINGS_AS_ERRORS}>:/WX>
        $<$<COMPILE_LANGUAGE:CXX>:/permissive->
        $<$<COMPILE_LANGUAGE:CXX>:/EHsc>
    )
    target_compile_definitions(x3t_compile_options INTERFACE
        _CRT_SECURE_NO_WARNINGS
    )
else()
    target_compile_options(x3t_compile_options INTERFACE
        -Wall
        -Wextra
        $<$<BOOL:${X3TRPC_WARNINGS_AS_ERRORS}>:-Werror>
    )
    if(UNIX)
        target_compile_definitions(x3t_compile_options INTERFACE _GNU_SOURCE)
    endif()
    if(X3TRPC_ENABLE_ASAN)
        target_compile_options(x3t_compile_options INTERFACE
            -fsanitize=address,undefined
            -fno-omit-frame-pointer
        )
        target_link_options(x3t_compile_options INTERFACE
            -fsanitize=address,undefined
        )
    endif()
endif()

# ==============================================================================
# Subprojects (Layered Architecture)
#   1. lib/x3tlib     -> Core primitives (no transport/RPC dependencies)
#   2. lib/transport  -> Virtual transport layer (UDP, TCP, SHM; decoupled from RPC)
#   3. RPC            -> RPC engine, CLI daemon/client, RPC test suites
#   4. cpp            -> Header-only C++17 RAII wrappers & C++ tests
# ==============================================================================

add_subdirectory(lib/x3tlib)
add_subdirectory(lib/transport)
add_subdirectory(RPC)

if(X3TRPC_BUILD_CPP)
    add_subdirectory(cpp)
endif()
