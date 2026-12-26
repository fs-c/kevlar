# What a build is of, for "made" in summary.json: writes OUTPUT, a C++ source with the VERSION and, if git and a repository
# are there, the commit of SOURCE_DIR and whether it has other changes. The file stays as it is if nothing changed.
set(Commit "")
set(Changed false)
if(GIT)
  set(ENV{GIT_OPTIONAL_LOCKS} 0)
  execute_process(COMMAND "${GIT}" rev-parse HEAD WORKING_DIRECTORY "${SOURCE_DIR}"
    OUTPUT_VARIABLE Commit RESULT_VARIABLE Result OUTPUT_STRIP_TRAILING_WHITESPACE ERROR_QUIET)
  if(Result EQUAL 0)
    # New files count too: the build compiles all that are there.
    execute_process(COMMAND "${GIT}" status --porcelain -- . WORKING_DIRECTORY "${SOURCE_DIR}"
      OUTPUT_VARIABLE Changes RESULT_VARIABLE Result ERROR_QUIET)
    if(Changes OR NOT Result EQUAL 0)
      set(Changed true)
    endif()
  else()
    set(Commit "")
  endif()
endif()
file(CONFIGURE OUTPUT "${OUTPUT}" @ONLY CONTENT [[
#include "app/version.h"

const char* const kVersion = "@VERSION@";
const char* const kCommit = "@Commit@";
const bool kChangedSinceCommit = @Changed@;
]])
