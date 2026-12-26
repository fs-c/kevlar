# What deobf has in C and C++. `mise run build` makes libraries of it in .build/, and the commands only load these: each says
# what it was built from, which plugin.py compares with what is here.
cmake_minimum_required(VERSION 3.28)
project(deobf LANGUAGES C)

if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE Release)
endif()

# Has the hash of the source as an argument of the compiler, so that another source is always compiled anew. version: of LLVM,
# where the library is for one.
function(add_native source version)
  set_property(DIRECTORY APPEND PROPERTY CMAKE_CONFIGURE_DEPENDS ${source})
  file(SHA256 ${CMAKE_CURRENT_SOURCE_DIR}/${source} hash)
  cmake_path(GET source STEM name)
  add_library(${name} MODULE ${source})
  set_target_properties(${name} PROPERTIES PREFIX "")
  target_compile_definitions(${name} PRIVATE "BUILT_FROM=\"deobf:${hash}:${version}\"")
endfunction()

add_native(termination.c "")

# The passes only work with the opt that they were built for: the one in PATH, each time that this runs.
set(oldest 22) # the first with llvm/Plugins/PassPlugin.h
find_program(opt opt NO_CACHE)
if(NOT opt)
  set(missing "opt is not in PATH")
else()
  execute_process(COMMAND ${opt} --version OUTPUT_VARIABLE said)
  string(REGEX MATCH "[0-9]+\\.[0-9]+\\.[0-9]+" version "${said}")
  find_package(LLVM ${version} EXACT CONFIG QUIET)
  include(CheckLanguage)
  check_language(CXX)
  if(version VERSION_LESS oldest)
    set(missing "${opt} is of LLVM ${version}, and they need ${oldest} or newer")
  elseif(NOT LLVM_FOUND)
    set(missing "the headers of LLVM ${version}, the version of ${opt}, were not found")
  elseif(NOT CMAKE_CXX_COMPILER)
    set(missing "there is no C++ compiler")
  endif()
endif()

if(missing)
  message(WARNING "The passes are not built: ${missing}. "
                  "`lift --opt`, `check-frame`, `frame-claims` and `origins` will not work, and all other commands will.")
else()
  enable_language(CXX)
  separate_arguments(LLVM_DEFINITIONS)
  foreach(name Sinks Origins)
    add_native(${name}.cpp ${version})
    target_include_directories(${name} SYSTEM PRIVATE ${LLVM_INCLUDE_DIRS})
    target_compile_definitions(${name} PRIVATE ${LLVM_DEFINITIONS})
    target_compile_features(${name} PRIVATE cxx_std_17)
    target_compile_options(${name} PRIVATE $<$<NOT:$<BOOL:${LLVM_ENABLE_RTTI}>>:-fno-rtti>)
  endforeach()
endif()
