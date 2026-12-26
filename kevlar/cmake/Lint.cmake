# Code style checks, see "Code style" in CONTRIBUTING.md. The lint target runs all of them; the quick
# ones (formatting and comments) are tests as well. A check whose tool is missing is skipped.

file(GLOB_RECURSE KEVLAR_STYLE_SOURCES CONFIGURE_DEPENDS
  src/*.h src/*.cpp tests/*.h tests/*.cpp tests/*.c)

# .clang-format-ignore needs clang-format 18.
find_program(KEVLAR_CLANG_FORMAT clang-format)
if(KEVLAR_CLANG_FORMAT)
  execute_process(COMMAND "${KEVLAR_CLANG_FORMAT}" --version OUTPUT_VARIABLE Version)
  if(Version MATCHES "version ([0-9]+)" AND CMAKE_MATCH_1 LESS 18)
    message(STATUS "clang-format ${CMAKE_MATCH_1} is older than 18: not checking the formatting")
    unset(KEVLAR_CLANG_FORMAT CACHE)
    set(KEVLAR_CLANG_FORMAT "")
  endif()
endif()
find_package(Python3 COMPONENTS Interpreter)
find_program(KEVLAR_RUN_CLANG_TIDY run-clang-tidy)

list(JOIN KEVLAR_STYLE_SOURCES "\n" Sources)
file(WRITE "${PROJECT_BINARY_DIR}/lint-sources.txt" "${Sources}\n")
set(Format "${KEVLAR_CLANG_FORMAT}" --dry-run -Werror "--files=${PROJECT_BINARY_DIR}/lint-sources.txt")
set(Comments "${Python3_EXECUTABLE}" "${PROJECT_SOURCE_DIR}/tools/lint_comments.py" "${PROJECT_SOURCE_DIR}")
# run-clang-tidy takes regular expressions for the files in compile_commands.json.
set(Tidy "${KEVLAR_RUN_CLANG_TIDY}" -quiet -hide-progress -p "${PROJECT_BINARY_DIR}" "^${PROJECT_SOURCE_DIR}/(src|tests)/")

set(Commands)
foreach(Check Format Comments Tidy)
  list(GET ${Check} 0 Tool)
  if(Tool)
    list(APPEND Commands COMMAND ${${Check}})
  else()
    list(APPEND Commands COMMAND "${CMAKE_COMMAND}" -E echo "lint: skipping ${Check}, its tool was not found")
  endif()
endforeach()
add_custom_target(lint ${Commands} WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}" VERBATIM)

if(KEVLAR_BUILD_TESTS)
  if(KEVLAR_CLANG_FORMAT)
    add_test(NAME lint.format COMMAND ${Format} WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}")
  endif()
  if(Python3_EXECUTABLE)
    add_test(NAME lint.comments COMMAND ${Comments})
  endif()
endif()
