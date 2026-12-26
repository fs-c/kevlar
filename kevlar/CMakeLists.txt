cmake_minimum_required(VERSION 3.28)

# The sources lean on clang's Microsoft extensions, so default to it when the
# user has not picked a compiler.
if(NOT DEFINED CMAKE_CXX_COMPILER AND NOT DEFINED ENV{CXX})
  find_program(KEVLAR_CLANGXX clang++)
  if(KEVLAR_CLANGXX)
    set(CMAKE_CXX_COMPILER "${KEVLAR_CLANGXX}")
  endif()
endif()

project(kevlar VERSION 0.1.0 DESCRIPTION "Windows kernel driver emulator" LANGUAGES C CXX)

if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
  message(FATAL_ERROR "KEVLAR needs clang (found ${CMAKE_CXX_COMPILER_ID})")
endif()
if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux" OR NOT CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64")
  message(FATAL_ERROR "KEVLAR only runs on x86-64 Linux")
endif()

if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE RelWithDebInfo CACHE STRING "Build type" FORCE)
endif()

option(KEVLAR_BUILD_TESTS "Build the test suite" ${PROJECT_IS_TOP_LEVEL})
option(KEVLAR_WERROR "Treat compiler warnings as errors" ${PROJECT_IS_TOP_LEVEL})
option(KEVLAR_CLANG_TIDY "Run clang-tidy (.clang-tidy) while compiling" OFF)
set(KEVLAR_ARCH "native" CACHE STRING "Value for -march")

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

include(cmake/Dependencies.cmake)

file(GLOB_RECURSE KEVLAR_SOURCES CONFIGURE_DEPENDS src/*.cpp)
list(REMOVE_ITEM KEVLAR_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/src/main.cpp")

# The warnings for KEVLAR's own code: kevlar_core, kevlar and the tests.
add_library(kevlar_warnings INTERFACE)
target_compile_options(kevlar_warnings INTERFACE
  # Hooks have the signatures that Unicorn wants, so many parameters go unused. For handlers, see below.
  -Wall -Wextra -Wno-unused-parameter
  # Structures are filled in partly, the rest by default member initializers.
  -Wno-missing-field-initializers
  $<$<BOOL:${KEVLAR_WERROR}>:-Werror>)
if(KEVLAR_CLANG_TIDY)
  find_program(KEVLAR_CLANG_TIDY_EXE clang-tidy REQUIRED)
  set(CMAKE_CXX_CLANG_TIDY "${KEVLAR_CLANG_TIDY_EXE}")
endif()

# Looks at git in each build, and compiles again only if something is different.
find_package(Git QUIET)
set(KEVLAR_VERSION_SOURCE "${CMAKE_CURRENT_BINARY_DIR}/version.cpp")
add_custom_target(kevlar_version BYPRODUCTS "${KEVLAR_VERSION_SOURCE}"
  COMMAND "${CMAKE_COMMAND}" "-DGIT=${GIT_EXECUTABLE}" "-DSOURCE_DIR=${CMAKE_CURRENT_SOURCE_DIR}" "-DVERSION=${PROJECT_VERSION}"
    "-DOUTPUT=${KEVLAR_VERSION_SOURCE}" -P "${CMAKE_CURRENT_SOURCE_DIR}/cmake/Version.cmake" VERBATIM)

add_library(kevlar_core STATIC ${KEVLAR_SOURCES} "${KEVLAR_VERSION_SOURCE}")
add_dependencies(kevlar_core kevlar_version)
target_include_directories(kevlar_core PUBLIC src)
# A handler that ignores what it was asked for reports a gap (engine/gaps.h). Where that makes no difference, the name of
# the parameter is in a comment.
set(KEVLAR_HANDLERS ${KEVLAR_SOURCES})
list(FILTER KEVLAR_HANDLERS INCLUDE REGEX "/src/(exports|kernel|user)/")
set_property(SOURCE ${KEVLAR_HANDLERS} APPEND PROPERTY COMPILE_OPTIONS -Wunused-parameter)
target_compile_options(kevlar_core
  PUBLIC
    -march=${KEVLAR_ARCH}
    # Windows ABI: 2-byte wchar_t, __declspec, anonymous structs.
    -fshort-wchar -fms-extensions -fdeclspec
    # NTSTATUS codes are written as unsigned literals throughout.
    -Wno-c++11-narrowing
)
target_compile_definitions(kevlar_core PUBLIC _GLIBCXX_ASSERTIONS)
find_package(Threads REQUIRED)
target_link_libraries(kevlar_core PUBLIC kevlar_unicorn Zydis::Zydis Threads::Threads PRIVATE kevlar_warnings)

add_executable(kevlar src/main.cpp)
target_link_libraries(kevlar PRIVATE kevlar_core kevlar_warnings)

# Where the values in a recording (--record) come from.
add_executable(kevlar-provenance tools/provenance/provenance.cpp)
target_include_directories(kevlar-provenance PRIVATE src) # for the form of the files
target_link_libraries(kevlar-provenance PRIVATE Zydis::Zydis kevlar_warnings)
target_compile_options(kevlar-provenance PRIVATE -O2)

if(KEVLAR_BUILD_TESTS)
  enable_testing()
  add_subdirectory(tests)
endif()

include(cmake/Lint.cmake)
