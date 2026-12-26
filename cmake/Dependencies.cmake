# Third-party dependencies.
#
# Unicorn is always fetched at a pinned release and patched (see patches/). Zydis is
# used from the system if a CMake package is found; set KEVLAR_SYSTEM_DEPS=OFF to
# always use the pinned version. Everything fetched is built statically.
include(FetchContent)

option(KEVLAR_SYSTEM_DEPS "Prefer an installed Zydis over a fetched one" ON)

set(KEVLAR_UNICORN_VERSION 2.1.4)
set(KEVLAR_ZYDIS_VERSION 4.1.1)
set(KEVLAR_GTEST_VERSION 1.17.0)

# --- Unicorn ----------------------------------------------------------------
# The patches add an instruction counter, which the guest's clock is based on, let writes
# to mapped memory take the fast path while hooks for unmapped memory exist, keep
# IA32_APIC_BASE, call code hooks only where they are wanted, hand out RAM block offsets without searching for gaps, and count the
# executions of each block in its translated code (for coverage, without a block hook).
# Instructions with a lock prefix are atomic for the engines of all threads. A second
# exception is not a double fault, as none is ever delivered inside of Unicorn.
message(STATUS "Unicorn ${KEVLAR_UNICORN_VERSION} (fetched, patched)")
# The patches' hash is part of the patch command, so that a build directory whose sources were
# fetched before a patch was added or changed applies it when it is configured again.
file(GLOB KevlarUnicornPatches "${CMAKE_CURRENT_LIST_DIR}/patches/unicorn-*.patch")
list(SORT KevlarUnicornPatches)
set(KevlarUnicornPatchHash "")
foreach(Patch IN LISTS KevlarUnicornPatches)
  file(SHA256 "${Patch}" Hash)
  string(APPEND KevlarUnicornPatchHash "${Hash}")
endforeach()
string(SHA256 KevlarUnicornPatchHash "${KevlarUnicornPatchHash}")
set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${KevlarUnicornPatches})
set(UNICORN_ARCH "x86" CACHE STRING "Enabled unicorn architectures" FORCE)
set(UNICORN_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(UNICORN_INSTALL OFF CACHE BOOL "" FORCE)
FetchContent_Declare(unicorn
  GIT_REPOSITORY https://github.com/unicorn-engine/unicorn.git
  GIT_TAG ${KEVLAR_UNICORN_VERSION}
  GIT_SHALLOW TRUE
  PATCH_COMMAND ${CMAKE_COMMAND} -DPATCH_DIR=${CMAKE_CURRENT_LIST_DIR}/patches -DPATTERN=unicorn-*.patch
                -DPATCHES_HASH=${KevlarUnicornPatchHash} -P ${CMAKE_CURRENT_LIST_DIR}/ApplyPatches.cmake
  EXCLUDE_FROM_ALL SYSTEM)
# Its warnings are not ours to fix.
set(KevlarCFlags "${CMAKE_C_FLAGS}")
string(APPEND CMAKE_C_FLAGS " -w")
FetchContent_MakeAvailable(unicorn)
set(CMAKE_C_FLAGS "${KevlarCFlags}")
add_library(kevlar_unicorn ALIAS unicorn)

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
  # Zydis still declares compatibility with CMake versions before 3.10, which CMake warns about.
  set(CMAKE_POLICY_VERSION_MINIMUM 3.10)
  FetchContent_MakeAvailable(zydis)
  unset(CMAKE_POLICY_VERSION_MINIMUM)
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
    target_compile_options(${Target} PUBLIC -fshort-wchar PRIVATE -w)
  endforeach()
endif()
