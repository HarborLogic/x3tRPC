# ==============================================================================
# x3t_cpp — Header-Only C++17 RAII Wrappers & Tests
# ==============================================================================

add_library(x3t_cpp INTERFACE)
add_library(x3t::cpp ALIAS x3t_cpp)

target_compile_features(x3t_cpp INTERFACE cxx_std_17)

target_include_directories(x3t_cpp
    INTERFACE
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}>
        $<BUILD_INTERFACE:${PROJECT_SOURCE_DIR}>
)

target_link_libraries(x3t_cpp
    INTERFACE
        x3t::rpc
        x3t::transport
        x3t::x3tlib
)

if(X3TRPC_BUILD_TESTS)
    add_executable(test_cpp_wrappers tests/test_cpp_wrappers.cpp)
    target_link_libraries(test_cpp_wrappers PRIVATE x3t::cpp x3t_compile_options)
    add_test(NAME test_cpp_wrappers COMMAND test_cpp_wrappers)
    set_tests_properties(test_cpp_wrappers PROPERTIES LABELS "cpp")

    add_executable(test_cpp_rpc tests/test_cpp_rpc.cpp)
    target_link_libraries(test_cpp_rpc PRIVATE x3t::cpp x3t_compile_options)
    add_test(NAME test_cpp_rpc COMMAND test_cpp_rpc)
    set_tests_properties(test_cpp_rpc PROPERTIES LABELS "cpp;rpc")
endif()
