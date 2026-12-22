cmake_minimum_required(VERSION 3.16)
project(pqfirmware_sim LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
# Feed clang-tidy / cppcheck without a second build system.
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

option(PQFIRMWARE_SANITIZE "Build with AddressSanitizer and UBSan (host only)" OFF)

find_package(Threads REQUIRED)

add_library(pqfirmware_sim STATIC
  src/descriptor.cpp
  src/hal.cpp
  src/accelerator.cpp
  src/command_router.cpp)
target_include_directories(pqfirmware_sim PUBLIC include)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqfirmware_sim PUBLIC
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wold-style-cast
    -Wshadow -Wnon-virtual-dtor
    -fno-exceptions -fno-rtti)
endif()

if(PQFIRMWARE_SANITIZE)
  target_compile_options(pqfirmware_sim PUBLIC
    -fsanitize=address,undefined -fno-omit-frame-pointer)
  target_link_options(pqfirmware_sim PUBLIC -fsanitize=address,undefined)
endif()

add_executable(pqfirmware_tests
  tests/main.cpp
  tests/test_descriptor.cpp
  tests/test_ring.cpp
  tests/test_registers.cpp
  tests/test_router.cpp
  tests/test_end_to_end.cpp)
target_link_libraries(pqfirmware_tests PRIVATE pqfirmware_sim Threads::Threads)

enable_testing()
add_test(NAME pqfirmware_host_sim COMMAND pqfirmware_tests)
