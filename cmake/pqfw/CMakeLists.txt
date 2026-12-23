cmake_minimum_required(VERSION 3.16)
project(pqfw_host_sim LANGUAGES CXX)

# Standalone CMake project for the layered pqfirmware core, kept under
# cmake/pqfw so the root host-sim CMakeLists.txt is untouched. Build with:
#   cmake -S cmake/pqfw -B build-pqfw-cmake -G Ninja
#   cmake --build build-pqfw-cmake
#   ctest --test-dir build-pqfw-cmake --output-on-failure

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

get_filename_component(PQFW_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/../.." ABSOLUTE)

file(GLOB_RECURSE PQFW_LIB_SOURCES CONFIGURE_DEPENDS
  "${PQFW_ROOT}/src/core/*.cpp"
  "${PQFW_ROOT}/src/crypto/*.cpp"
  "${PQFW_ROOT}/src/fips/*.cpp"
  "${PQFW_ROOT}/src/protocol/*.cpp"
  "${PQFW_ROOT}/src/boot/*.cpp"
  "${PQFW_ROOT}/src/fault/*.cpp"
  "${PQFW_ROOT}/src/app/attestation_service.cpp"
  "${PQFW_ROOT}/src/app/command_session.cpp"
  "${PQFW_ROOT}/bsp/sim_host/sim_*.cpp")
file(GLOB_RECURSE PQFW_TEST_SOURCES CONFIGURE_DEPENDS
  "${PQFW_ROOT}/tests/unit/*.cpp"
  "${PQFW_ROOT}/tests/fault_inject/*.cpp")

add_library(pqfw_core STATIC ${PQFW_LIB_SOURCES})
target_include_directories(pqfw_core PUBLIC "${PQFW_ROOT}/include")

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
  target_compile_options(pqfw_core PUBLIC
    -Wall -Wextra -Wpedantic -Werror
    -Wconversion -Wsign-conversion -Wold-style-cast
    -Wshadow -Wnon-virtual-dtor -Wswitch-enum
    -fno-exceptions -fno-rtti)
endif()

add_executable(pqfw_tests ${PQFW_TEST_SOURCES})
target_link_libraries(pqfw_tests PRIVATE pqfw_core)
target_include_directories(pqfw_tests PRIVATE "${PQFW_ROOT}/bsp" "${PQFW_ROOT}/tests/unit")
target_compile_definitions(pqfw_tests PRIVATE PQFW_FAULT_INJECTION)

enable_testing()
add_test(NAME pqfw_layered_host_sim COMMAND pqfw_tests)
