cmake_minimum_required(VERSION 3.24)

project(Heartstrings LANGUAGES CXX)

if(NOT UNIX)
    message(FATAL_ERROR "The C++ handler test target currently requires a POSIX platform.")
endif()

find_package(GTest QUIET)
find_package(Threads REQUIRED)
find_package(OpenSSL REQUIRED)

if(GTest_FOUND)
    enable_testing()

    add_executable(heartstrings_handler_tests tests/handler_tests.cpp)
    target_compile_features(heartstrings_handler_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_handler_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_handler_tests PRIVATE GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_handler_tests COMMAND heartstrings_handler_tests)

    add_executable(heartstrings_config_parser_tests tests/config_parser_tests.cpp)
    target_compile_features(heartstrings_config_parser_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_config_parser_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_config_parser_tests PRIVATE GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_config_parser_tests COMMAND heartstrings_config_parser_tests)

    add_executable(heartstrings_general_server_tests tests/general_server_tests.cpp)
    target_compile_features(heartstrings_general_server_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_general_server_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_general_server_tests PRIVATE GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})
    add_dependencies(heartstrings_general_server_tests heartstrings_server_release)

    add_test(NAME heartstrings_general_server_tests COMMAND heartstrings_general_server_tests)
endif()

add_library(heartstrings STATIC NetworkingCore/Heartstrings.cpp)
target_compile_features(heartstrings PUBLIC cxx_std_23)
target_include_directories(heartstrings PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}")
target_link_libraries(heartstrings PUBLIC OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})

if(GTest_FOUND)
    add_executable(heartstrings_portable_server_tests tests/portable_server_tests.cpp)
    target_compile_features(heartstrings_portable_server_tests PRIVATE cxx_std_23)
    target_link_libraries(heartstrings_portable_server_tests PRIVATE heartstrings GTest::gtest_main)

    add_test(NAME heartstrings_portable_server_tests COMMAND heartstrings_portable_server_tests)

    add_executable(heartstrings_post_quantum_portable_tests tests/post_quantum_portable_tests.cpp)
    target_compile_features(heartstrings_post_quantum_portable_tests PRIVATE cxx_std_23)
    target_link_libraries(heartstrings_post_quantum_portable_tests PRIVATE
        GTest::gtest_main OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})

    add_executable(heartstrings_tier1_hardening_tests tests/tier1_hardening_tests.cpp)
    target_compile_features(heartstrings_tier1_hardening_tests PRIVATE cxx_std_23)
    target_compile_definitions(heartstrings_tier1_hardening_tests PRIVATE
        HEARTSTRINGS_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_tier1_hardening_tests PRIVATE
        GTest::gtest_main OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_tier1_hardening_tests COMMAND heartstrings_tier1_hardening_tests)

    add_executable(heartstrings_db_crud_tests tests/db_crud_tests.cpp)
    target_compile_features(heartstrings_db_crud_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_db_crud_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_definitions(heartstrings_db_crud_tests PRIVATE
        HEARTSTRINGS_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_db_crud_tests PRIVATE
        GTest::gtest_main Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_db_crud_tests COMMAND heartstrings_db_crud_tests)

    add_executable(heartstrings_core_bugfix_tests tests/core_bugfix_tests.cpp)
    target_compile_features(heartstrings_core_bugfix_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_core_bugfix_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_core_bugfix_tests PRIVATE
        GTest::gtest_main OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_core_bugfix_tests COMMAND heartstrings_core_bugfix_tests)

    add_executable(heartstrings_pattern_detection_tests tests/pattern_detection_tests.cpp)
    target_compile_features(heartstrings_pattern_detection_tests PRIVATE cxx_std_23)
    target_include_directories(heartstrings_pattern_detection_tests PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}")
    target_compile_definitions(heartstrings_pattern_detection_tests PRIVATE
        HEARTSTRINGS_SOURCE_DIR="${CMAKE_CURRENT_SOURCE_DIR}")
    target_link_libraries(heartstrings_pattern_detection_tests PRIVATE
        GTest::gtest_main OpenSSL::SSL OpenSSL::Crypto Threads::Threads ${CMAKE_DL_LIBS})

    add_test(NAME heartstrings_pattern_detection_tests COMMAND heartstrings_pattern_detection_tests)
endif()
add_executable(heartstrings_server_release NetworkingCore/ServerMain.cpp)
target_compile_features(heartstrings_server_release PRIVATE cxx_std_23)
target_link_libraries(heartstrings_server_release PRIVATE heartstrings)
set(HEARTSTRINGS_PQ_STATICLIB "${CMAKE_CURRENT_SOURCE_DIR}/PostQuantum/target/release/libheartstrings_post_quantum.a")
if(EXISTS "${HEARTSTRINGS_PQ_STATICLIB}")
    target_compile_definitions(heartstrings_server_release PRIVATE HEARTSTRINGS_PQ_STATIC)
    target_link_libraries(heartstrings_server_release PRIVATE "${HEARTSTRINGS_PQ_STATICLIB}")
endif()

add_custom_command(TARGET heartstrings_server_release POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E copy_if_different
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/general/heartstrings.conf"
        "$<TARGET_FILE_DIR:heartstrings_server_release>/heartstrings.conf"
    COMMAND ${CMAKE_COMMAND} -E copy_directory
        "${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/general/www"
        "$<TARGET_FILE_DIR:heartstrings_server_release>/www"
    COMMENT "Copying heartstrings.conf and www/ next to heartstrings_server_release"
)

option(HEARTSTRINGS_FETCH_FOUNDATIONDB
    "Automatically download the bundled Apple FoundationDB runtime if missing" OFF)

if(HEARTSTRINGS_FETCH_FOUNDATIONDB AND NOT EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/lib")
    message(STATUS "Fetching bundled Apple FoundationDB runtime...")
    execute_process(
        COMMAND "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/fetch_foundationdb.sh"
        RESULT_VARIABLE FDB_FETCH_RESULT
    )
    if(NOT FDB_FETCH_RESULT EQUAL 0)
        message(FATAL_ERROR "Failed to fetch bundled FoundationDB runtime (exit code ${FDB_FETCH_RESULT})")
    endif()
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/lib")
    add_custom_command(TARGET heartstrings_server_release POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_FILE_DIR:heartstrings_server_release>/foundationdb/lib"
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/lib"
            "$<TARGET_FILE_DIR:heartstrings_server_release>/foundationdb/lib"
        COMMENT "Shipping bundled FoundationDB C client library next to heartstrings_server_release"
    )
endif()

if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/bin")
    add_custom_command(TARGET heartstrings_server_release POST_BUILD
        COMMAND ${CMAKE_COMMAND} -E make_directory
            "$<TARGET_FILE_DIR:heartstrings_server_release>/foundationdb/bin"
        COMMAND ${CMAKE_COMMAND} -E copy_directory
            "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/bin"
            "$<TARGET_FILE_DIR:heartstrings_server_release>/foundationdb/bin"
        COMMAND ${CMAKE_COMMAND} -E copy_if_different
            "${CMAKE_CURRENT_SOURCE_DIR}/FoundationDB/start_local_fdb.sh"
            "$<TARGET_FILE_DIR:heartstrings_server_release>/foundationdb/start_local_fdb.sh"
        COMMENT "Shipping bundled FoundationDB server binaries next to heartstrings_server_release"
    )
endif()
