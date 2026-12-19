# Third-party dependencies.
#
# Installed copies are used when they are found (pkg-config for Unicorn, a CMake
# package for Zydis). Anything missing is fetched at a pinned release and built
# statically. Set KEVLAR_SYSTEM_DEPS=OFF to always use the pinned versions.
include(FetchContent)

option(KEVLAR_SYSTEM_DEPS "Prefer installed Unicorn and Zydis over fetched ones" ON)

set(KEVLAR_UNICORN_VERSION 2.1.4)
set(KEVLAR_ZYDIS_VERSION 4.1.1)
set(KEVLAR_GTEST_VERSION 1.17.0)

# --- Unicorn ----------------------------------------------------------------
if(KEVLAR_SYSTEM_DEPS)
  find_package(PkgConfig QUIET)
  if(PkgConfig_FOUND)
    pkg_check_modules(UNICORN QUIET IMPORTED_TARGET "unicorn>=${KEVLAR_UNICORN_VERSION}")
  endif()
endif()

if(UNICORN_FOUND)
  message(STATUS "Unicorn ${UNICORN_VERSION} (installed)")
  add_library(kevlar_unicorn ALIAS PkgConfig::UNICORN)
else()
  message(STATUS "Unicorn ${KEVLAR_UNICORN_VERSION} (fetched)")
  set(UNICORN_ARCH "x86" CACHE STRING "Enabled unicorn architectures" FORCE)
  set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
  set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(unicorn
    GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
    GIT_TAG ${KEVLAR_UNICORN_VERSION}
    GIT_SHALLOW TRUE
    EXCLUDE_FROM_ALL SYSTEM)
  FetchContent_MakeAvailable(unicorn)
  add_library(kevlar_unicorn ALIAS unicorn)
endif()

# --- Zydis ------------------------------------------------------------------
if(KEVLAR_SYSTEM_DEPS)
  find_package(zydis ${KEVLAR_ZYDIS_VERSION} CONFIG QUIET)
endif()

if(zydis_FOUND)
  message(STATUS "Zydis ${zydis_VERSION} (installed)")
else()
  message(STATUS "Zydis ${KEVLAR_ZYDIS_VERSION} (fetched)")
  foreach(Feature TOOLS EXAMPLES MAN DOXYGEN TESTS)
    set(ZYDIS_BUILD_${Feature} OFF CACHE BOOL "" FORCE)
  endforeach()
  FetchContent_Declare(zydis
    GIT_REPOSITORY https://github.com/zyantific/zydis.git
    GIT_TAG v${KEVLAR_ZYDIS_VERSION}
    GIT_SHALLOW TRUE
    EXCLUDE_FROM_ALL SYSTEM)
  FetchContent_MakeAvailable(zydis)
  if(NOT TARGET Zydis::Zydis)
    add_library(Zydis::Zydis ALIAS Zydis)
  endif()
endif()

# --- GoogleTest -------------------------------------------------------------
# Always built here: it has to share our 2-byte wchar_t ABI (-fshort-wchar), so an
# installed copy cannot be used.
if(KEVLAR_BUILD_TESTS)
  set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
  FetchContent_Declare(googletest
    GIT_REPOSITORY https://github.com/google/googletest.git
    GIT_TAG v${KEVLAR_GTEST_VERSION}
    GIT_SHALLOW TRUE
    EXCLUDE_FROM_ALL SYSTEM)
  FetchContent_MakeAvailable(googletest)
  foreach(Target gtest gtest_main)
    target_compile_options(${Target} PUBLIC -fshort-wchar)
  endforeach()
endif()
