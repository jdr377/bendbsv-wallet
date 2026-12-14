cmake_minimum_required(VERSION 3.16)
project(bendbsv_wallet_shell C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(BendBSV 2.0 REQUIRED)

add_executable(wallet_shell wallet_shell.c)
target_link_libraries(wallet_shell PRIVATE BendBSV::bendbsv)
target_compile_options(wallet_shell PRIVATE -Wall -Wextra -Werror)

add_executable(header_archive header_archive.c)
target_link_libraries(header_archive PRIVATE BendBSV::bendbsv)
target_compile_options(header_archive PRIVATE -Wall -Wextra -Werror)

add_executable(wallet_endpoint wallet_endpoint.c wallet_http.c wallet_actions.c wallet_history.c wallet_spend.c wallet_state.c wallet_outbox.c wallet_chain.c wallet_operator.c)
target_link_libraries(wallet_endpoint PRIVATE BendBSV::bendbsv)
target_compile_options(wallet_endpoint PRIVATE -Wall -Wextra -Werror)
