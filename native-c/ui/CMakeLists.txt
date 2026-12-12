cmake_minimum_required(VERSION 3.16)
project(bendbsv_native_wallet_ui C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(BW_SANITIZERS "Build with AddressSanitizer and UndefinedBehaviorSanitizer (Linux dev)" OFF)

find_package(PkgConfig REQUIRED)
pkg_check_modules(GTK4 REQUIRED gtk4>=4.14)
pkg_check_modules(GLIB REQUIRED glib-2.0>=2.72 gobject-2.0 gio-2.0)
pkg_check_modules(JSONGLIB REQUIRED json-glib-1.0)

if(BW_SANITIZERS)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

add_library(bw_ui STATIC
  src/bw_operator.c
  src/bw_client.c
  src/bw_app.c
  src/bw_overview.c
  src/bw_history.c
  src/bw_connections.c
  src/bw_profile_send.c
  src/bw_diagnostics.c
)
target_include_directories(bw_ui PUBLIC include)
target_include_directories(bw_ui SYSTEM PUBLIC ${GTK4_INCLUDE_DIRS} ${GLIB_INCLUDE_DIRS} ${JSONGLIB_INCLUDE_DIRS})
target_link_directories(bw_ui PUBLIC ${GTK4_LIBRARY_DIRS} ${GLIB_LIBRARY_DIRS} ${JSONGLIB_LIBRARY_DIRS})
target_link_libraries(bw_ui PUBLIC ${GTK4_LIBRARIES} ${GLIB_LIBRARIES} ${JSONGLIB_LIBRARIES})
target_compile_options(bw_ui PRIVATE -Wall -Wextra -Wpedantic -Werror -Wformat=2)

add_executable(bendbsv_wallet_ui src/main.c)
target_link_libraries(bendbsv_wallet_ui PRIVATE bw_ui)
target_compile_options(bendbsv_wallet_ui PRIVATE -Wall -Wextra -Wpedantic -Werror -Wformat=2)

add_executable(bw_fake_wallet tools/bw_fake_wallet.c)
target_include_directories(bw_fake_wallet SYSTEM PRIVATE ${GLIB_INCLUDE_DIRS})
target_link_directories(bw_fake_wallet PRIVATE ${GLIB_LIBRARY_DIRS})
target_link_libraries(bw_fake_wallet PRIVATE ${GLIB_LIBRARIES})
target_compile_options(bw_fake_wallet PRIVATE -Wall -Wextra -Wpedantic -Werror -Wformat=2)

include(CTest)
if(BUILD_TESTING)
  add_executable(test_smoke test/test_smoke.c)
  target_link_libraries(test_smoke PRIVATE bw_ui)
  target_compile_options(test_smoke PRIVATE -Wall -Wextra -Wpedantic -Werror -Wformat=2)
  add_test(NAME smoke COMMAND test_smoke)

  foreach(extra_test IN ITEMS test_client test_history test_fake_wallet test_snapshot_views)
    if(EXISTS ${CMAKE_CURRENT_SOURCE_DIR}/test/${extra_test}.c)
      add_executable(${extra_test} test/${extra_test}.c)
      target_link_libraries(${extra_test} PRIVATE bw_ui)
      target_compile_options(${extra_test} PRIVATE -Wall -Wextra -Wpedantic -Werror -Wformat=2)
      add_test(NAME ${extra_test} COMMAND ${extra_test})
      set_tests_properties(${extra_test} PROPERTIES ENVIRONMENT "G_DEBUG=fatal-warnings;BW_FAKE_WALLET=$<TARGET_FILE:bw_fake_wallet>")
    endif()
  endforeach()
  set_tests_properties(test_snapshot_views PROPERTIES SKIP_RETURN_CODE 77)
endif()
