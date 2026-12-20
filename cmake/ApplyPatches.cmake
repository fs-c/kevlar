# Applies the patches PATCH_DIR/PATTERN, in name order, to the git checkout in the current
# directory. It runs whenever the dependency is configured, so it has to know what it applied:
# .kevlar-patches lists the patches applied so far, with their hashes. Patches that follow them
# are applied; if one of those listed changed or is gone, the checkout is reset to what was
# fetched and all of them are applied again. A patch cannot tell whether it was applied once a
# later patch changed the lines around its own, so the list is not taken from the sources.
#
# PATCHES_HASH is not used here: it only makes the patch command change when the patches do
# (see Dependencies.cmake).
find_package(Git REQUIRED QUIET)
file(GLOB Patches "${PATCH_DIR}/${PATTERN}")
list(SORT Patches)
set(Wanted "")
foreach(Patch IN LISTS Patches)
  get_filename_component(Name "${Patch}" NAME)
  file(SHA256 "${Patch}" Hash)
  list(APPEND Wanted "${Name} ${Hash}")
endforeach()

set(Stamp "${CMAKE_CURRENT_SOURCE_DIR}/.kevlar-patches")
set(Applied "")
if(EXISTS "${Stamp}")
  file(STRINGS "${Stamp}" Applied)
  list(LENGTH Applied Count)
  list(SUBLIST Wanted 0 ${Count} Prefix)
  if(NOT Prefix STREQUAL Applied)
    message(STATUS "The patches changed: applying them to the fetched sources again")
    execute_process(COMMAND ${GIT_EXECUTABLE} reset --hard --quiet HEAD RESULT_VARIABLE Failed)
    if(Failed)
      message(FATAL_ERROR "Cannot reset ${CMAKE_CURRENT_SOURCE_DIR}: delete it to fetch it again")
    endif()
    set(Applied "")
  endif()
else()
  # Sources patched before the list existed: the patches that apply in reverse, up to the first
  # that does not, were applied.
  foreach(Patch IN LISTS Patches)
    execute_process(COMMAND ${GIT_EXECUTABLE} apply --reverse --check ${Patch}
      RESULT_VARIABLE NotApplied OUTPUT_QUIET ERROR_QUIET)
    if(NotApplied)
      break()
    endif()
    list(LENGTH Applied Count)
    list(GET Wanted ${Count} Entry)
    list(APPEND Applied "${Entry}")
  endforeach()
endif()

list(LENGTH Applied First)
list(LENGTH Patches Count)
foreach(Index RANGE ${First} ${Count})
  if(Index EQUAL Count)
    break()
  endif()
  list(GET Patches ${Index} Patch)
  execute_process(COMMAND ${GIT_EXECUTABLE} apply ${Patch} RESULT_VARIABLE Failed)
  if(Failed)
    message(FATAL_ERROR "Cannot apply ${Patch}")
  endif()
  message(STATUS "Applied ${Patch}")
  list(GET Wanted ${Index} Entry)
  list(APPEND Applied "${Entry}")
endforeach()
list(JOIN Applied "\n" Lines)
file(WRITE "${Stamp}" "${Lines}\n")
