cmake_minimum_required(VERSION 3.16)
project(pqfirmware_sim LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(pqfirmware_sim STATIC src/hal.cpp src/accelerator.cpp)
target_include_directories(pqfirmware_sim PUBLIC include)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqfirmware_sim PUBLIC
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wold-style-cast
    -Wshadow -Wnon-virtual-dtor
    -fno-exceptions -fno-rtti)
endif()

add_executable(pqfirmware_tests tests/test_pqfirmware.cpp)
target_link_libraries(pqfirmware_tests PRIVATE pqfirmware_sim)

enable_testing()
add_test(NAME pqfirmware_host_sim COMMAND pqfirmware_tests)
