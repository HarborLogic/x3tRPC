# ==============================================================================
# x3tlib — Core Cross-Platform Foundation Library
# ==============================================================================

set(X3TLIB_SOURCES
    x3t_bytebuf.c
    x3t_crypto.c
    x3t_ht.c
    x3t_logger.c
    x3t_mempool.c
    x3t_rb.c
    x3t_rbp.c
    x3t_spsc_queue.c
    x3t_thread.c
    x3t_thread_pool.c
)

set(X3TLIB_HEADERS
    x3t_bytebuf.h
    x3t_byteswap.h
    x3t_crypto.h
    x3t_ht.h
    x3t_logger.h
    x3t_mempool.h
    x3t_rb.h
    x3t_rbp.h
    x3t_spsc_queue.h
    x3t_thread.h
    x3t_thread_pool.h
    x3t_time.h
    x3tlib.h
)

add_library(x3tlib STATIC ${X3TLIB_SOURCES} ${X3TLIB_HEADERS})
add_library(x3t::x3tlib ALIAS x3tlib)

target_include_directories(x3tlib
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
)

target_link_libraries(x3tlib
    PRIVATE
        x3t_compile_options
    PUBLIC
        Threads::Threads
)

if(WIN32)
    target_link_libraries(x3tlib PUBLIC bcrypt)
elseif(UNIX AND NOT APPLE)
    find_library(X3T_RT_LIBRARY rt)
    if(X3T_RT_LIBRARY)
        target_link_libraries(x3tlib PUBLIC ${X3T_RT_LIBRARY})
    endif()
endif()

# ==============================================================================
# x3tlib Unit Tests
# ==============================================================================

if(X3TRPC_BUILD_TESTS)
    set(X3TLIB_TESTS
        test_bytebuf
        test_ht
        test_logger
        test_rbp
        test_crypto
        test_x3tlib
    )

    foreach(_test IN LISTS X3TLIB_TESTS)
        add_executable(${_test} "tests/${_test}.c")
        target_link_libraries(${_test} PRIVATE x3t::x3tlib x3t_compile_options)
        if(UNIX AND _test STREQUAL "test_bytebuf")
            target_link_libraries(${_test} PRIVATE m)
        endif()
        add_test(NAME ${_test} COMMAND ${_test})
        set_tests_properties(${_test} PROPERTIES LABELS "x3tlib")
    endforeach()
endif()
