# ==============================================================================
# x3t_transport — Cross-Platform Virtual Transport Layer (UDP, TCP, SHM)
# ==============================================================================

set(X3T_TRANSPORT_SOURCES
    sockdrvcommon.c
)

set(X3T_TRANSPORT_HEADERS
    transport.h
    inetsockopt.h
    sockdrvcommon.h
    transport_tcp.h
    transport_shm.h
    transport_shm_internal.h
)

if(WIN32)
    list(APPEND X3T_TRANSPORT_SOURCES
        transport_win32.c
        transport_tcp_win32.c
        transport_shm_win32.c
    )
    list(APPEND X3T_TRANSPORT_HEADERS
        transport_win32.h
    )
else()
    list(APPEND X3T_TRANSPORT_SOURCES
        transport_unix.c
        transport_tcp_unix.c
        transport_shm_unix.c
    )
    list(APPEND X3T_TRANSPORT_HEADERS
        transport_unix.h
    )
endif()

add_library(x3t_transport STATIC ${X3T_TRANSPORT_SOURCES} ${X3T_TRANSPORT_HEADERS})
add_library(x3t::transport ALIAS x3t_transport)

target_include_directories(x3t_transport
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/..>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
)

target_link_libraries(x3t_transport
    PRIVATE
        x3t_compile_options
    PUBLIC
        x3t::x3tlib
)

if(WIN32)
    target_link_libraries(x3t_transport PUBLIC ws2_32 iphlpapi advapi32)
endif()

# ==============================================================================
# Transport Examples
# ==============================================================================

if(X3TRPC_BUILD_EXAMPLES)
    add_executable(example_server examples/server.c)
    target_link_libraries(example_server PRIVATE x3t::transport x3t_compile_options)

    add_executable(example_client examples/client.c)
    target_link_libraries(example_client PRIVATE x3t::transport x3t_compile_options)
endif()

# ==============================================================================
# Transport Unit & Remediation Tests
# ==============================================================================

if(X3TRPC_BUILD_TESTS)
    set(X3T_TRANSPORT_TESTS
        test_endpoint_str
        test_large_iov
        test_one_destination
        test_rss
        test_shm
        test_tcp
        test_tcp_remediation
        test_transport_mempool
        test_udp_remediation
        test_vtable
    )

    if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
        list(APPEND X3T_TRANSPORT_TESTS test_linux_features)
    endif()

    foreach(_test IN LISTS X3T_TRANSPORT_TESTS)
        add_executable(${_test} "tests/${_test}.c")
        target_link_libraries(${_test} PRIVATE x3t::transport x3t_compile_options)
        add_test(NAME ${_test} COMMAND ${_test})
        set_tests_properties(${_test} PROPERTIES LABELS "transport")
    endforeach()
endif()
