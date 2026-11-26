# ==============================================================================
# x3tRPC — Remote Procedure Call Engine, CLI & Tests
# ==============================================================================

add_library(x3tRPC STATIC
    x3tRPC.c
    x3tRPC.h
)
add_library(x3t::rpc ALIAS x3tRPC)

target_include_directories(x3tRPC
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
)

target_link_libraries(x3tRPC
    PRIVATE
        x3t_compile_options
    PUBLIC
        x3t::transport
        x3t::x3tlib
)

if(WIN32)
    target_link_libraries(x3tRPC PUBLIC bcrypt)
endif()

# ==============================================================================
# Standalone Server & Client CLI Executables
# ==============================================================================

if(X3TRPC_BUILD_CLI)
    add_executable(x3trpc_server server_main.c)
    target_link_libraries(x3trpc_server PRIVATE x3t::rpc x3t_compile_options)

    add_executable(x3trpc_client client_main.c)
    target_link_libraries(x3trpc_client PRIVATE x3t::rpc x3t_compile_options)
endif()

# ==============================================================================
# RPC Core, Auth/Security & Performance Test Suites
# ==============================================================================

if(X3TRPC_BUILD_TESTS)
    add_executable(test_rpc_core tests/test_rpc_core.c)
    target_link_libraries(test_rpc_core PRIVATE x3t::rpc x3t_compile_options)
    add_test(NAME test_rpc_core COMMAND test_rpc_core)
    set_tests_properties(test_rpc_core PROPERTIES LABELS "rpc")

    add_executable(test_rpc_auth tests/test_rpc_auth.c)
    target_link_libraries(test_rpc_auth PRIVATE x3t::rpc x3t_compile_options)
    add_test(NAME test_rpc_auth COMMAND test_rpc_auth)
    set_tests_properties(test_rpc_auth PROPERTIES LABELS "rpc;security")

    add_executable(test_rpc_perf tests/test_rpc_perf.c)
    target_link_libraries(test_rpc_perf PRIVATE x3t::rpc x3t_compile_options)
    if(WIN32)
        target_link_libraries(test_rpc_perf PRIVATE winmm)
    endif()
    if(X3TRPC_RUN_PERF_TEST)
        add_test(NAME test_rpc_perf COMMAND test_rpc_perf)
        set_tests_properties(test_rpc_perf PROPERTIES LABELS "rpc;benchmark")
    endif()
endif()
