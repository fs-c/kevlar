#!/bin/bash
set -e
cd "$(dirname "$0")"
ROOT="$PWD"
CXX="${CXX:-clang++}"
if [[ -z "${UC_INC:-}" || -z "${UC_LIB:-}" ]]; then
  UC_ROOT="$(python3 -c 'import unicorn, os; print(os.path.dirname(unicorn.__file__))')"
  UC_INC="${UC_INC:-$UC_ROOT/include}"
  UC_LIB="${UC_LIB:-$UC_ROOT/lib}"
fi
CXXFLAGS=(-std=c++20 -O2 -g -march=native -fshort-wchar -fms-extensions -fdeclspec
  -Wno-unknown-pragmas -Wno-write-strings -Wno-c++11-narrowing -Wno-deprecated-declarations
  -Wno-invalid-source-encoding -Wno-missing-declarations -Wno-unused-variable -Wno-unused-function
  -Wno-unused-but-set-variable -Wno-format -Wno-format-extra-args -Wno-parentheses -Wno-switch
  -Wno-sign-compare -Wno-macro-redefined
  -D_GLIBCXX_ASSERTIONS -DZYDIS_STATIC_BUILD -DZYCORE_STATIC_BUILD
  -I "$ROOT/port" -I "$ROOT/KEVLAR" -I "$ROOT/libs" -I "$ROOT/extern/Zydis/include" -I "$UC_INC")
mkdir -p build/obj
SRCS=()
while IFS= read -r f; do SRCS+=("$f"); done < <(find KEVLAR -name '*.cpp' | sort)
SRCS+=(libs/Logger/Logger.cpp libs/PEMapper/pefile.cpp libs/SymParser/symparser.cpp port/win32_compat.cpp)
for f in "${SRCS[@]}"; do
  obj="build/obj/$(echo "$f" | tr '/' '_').o"
  if [[ ! -f "$obj" || "$f" -nt "$obj" || -n "$(find KEVLAR libs port -name '*.h' -newer "$obj" -print -quit)" ]]; then
    echo "CXX $f"
    "$CXX" "${CXXFLAGS[@]}" -c "$f" -o "$obj" || exit 1
  fi
done
echo "LINK"
"$CXX" -o build/kevlar build/obj/*.o extern/Zydis/lib/libzydis.a "$UC_LIB/libunicorn.so.2" -Wl,-rpath,"$UC_LIB" -lpthread -ldl -lm
echo "OK build/kevlar"
