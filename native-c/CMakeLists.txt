cmake_minimum_required(VERSION 3.16)
project(bendbsv_wallet_shell C)

set(CMAKE_C_STANDARD 99)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(BendBSV 2.0 REQUIRED)

add_executable(wallet_shell wallet_shell.c)
target_link_libraries(wallet_shell PRIVATE BendBSV::bendbsv)
target_compile_options(wallet_shell PRIVATE -Wall -Wextra -Werror)
