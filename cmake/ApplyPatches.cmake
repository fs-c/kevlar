# Applies the patches PATCH_DIR/PATTERN, in name order, to the source tree in the current
# directory, unless they are applied already.
find_package(Git REQUIRED QUIET)
file(GLOB Patches "${PATCH_DIR}/${PATTERN}")
list(SORT Patches)
foreach(Patch IN LISTS Patches)
  execute_process(COMMAND ${GIT_EXECUTABLE} apply --reverse --check ${Patch}
    RESULT_VARIABLE AlreadyApplied OUTPUT_QUIET ERROR_QUIET)
  if(AlreadyApplied EQUAL 0)
    continue()
  endif()
  execute_process(COMMAND ${GIT_EXECUTABLE} apply ${Patch} RESULT_VARIABLE Failed)
  if(Failed)
    message(FATAL_ERROR "Cannot apply ${Patch}")
  endif()
  message(STATUS "Applied ${Patch}")
endforeach()
