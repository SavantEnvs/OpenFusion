#!/usr/bin/env bash
#
# mayhem/build.sh — builds the OpenFusion server code twice (sanitized, for the fuzz harnesses; and with
# the project's normal flags, for the functional oracle) and links the harnesses against it.
# Runs in /mayhem as `mayhem`, offline: tdata and sqlite come from the image (see mayhem/Dockerfile).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# main.cpp includes ../version.h (the Makefile touches it; it is gitignored, so build.sh makes it)
touch version.h

CXXSRC=$(ls src/core/*.cpp src/servers/*.cpp src/db/*.cpp src/sandbox/*.cpp src/*.cpp)
CSRC="vendor/bcrypt/bcrypt.c vendor/bcrypt/crypt_blowfish.c vendor/bcrypt/crypt_gensalt.c vendor/bcrypt/wrapper.c"
DEFS=(-DPROTOCOL_VERSION=104 '-DGIT_VERSION="mayhem"' -DCONFIG_NOSANDBOX=1 -I"$SRC/src" -I"$SRC/vendor")

# build_objs <dir> <flags...>: compile the server in parallel (main() renamed so main.cpp's helper
# functions link in).
build_objs() {
  local out="$1"; shift
  rm -rf "$out"; mkdir -p "$out"
  local f o
  for f in $CXXSRC; do
    o="$out/$(echo "$f" | tr / _).o"
    while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
    $CXX "$@" -std=c++17 "${DEFS[@]}" -Dmain=of_server_main -c "$f" -o "$o" &
  done
  for f in $CSRC; do
    o="$out/$(echo "$f" | tr / _).o"
    while [ "$(jobs -rp | wc -l)" -ge "$MAYHEM_JOBS" ]; do wait -n; done
    $CC "$@" "${DEFS[@]}" -c "$f" -o "$o" &
  done
  wait   # `set -e` does not see background failures; check every job below
  for f in $CXXSRC $CSRC; do
    [ -s "$out/$(echo "$f" | tr / _).o" ] || { echo "failed to compile $f" >&2; exit 1; }
  done
}

# 1) sanitized project objects (ASan+UBSan halting, DWARF 3)
build_objs build/san $SANITIZER_FLAGS $DEBUG_FLAGS -O1
# (the in-tree main.cpp's of_server_main is never called)

# 2) harnesses: fuzzer binary + standalone reproducer
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o build/standalone_main.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.cc -o build/lsan_off.o
for h in fuzz_shard_packet fuzz_login_packet; do
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS -O1 -std=c++17 "${DEFS[@]}" -c mayhem/$h.cpp -o build/$h.o
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE build/$h.o build/san/*.o build/lsan_off.o \
       -lsqlite3 -lpthread -o /mayhem/$h
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS build/$h.o build/standalone_main.o build/san/*.o build/lsan_off.o \
       -lsqlite3 -lpthread -o /mayhem/$h-standalone
done

# 3) functional oracle with the project's NORMAL flags (no sanitizers), run by mayhem/test.sh
build_objs build/test -O2 $COVERAGE_FLAGS
$CXX -O2 $COVERAGE_FLAGS -std=c++17 "${DEFS[@]}" -c mayhem/oracle.cpp -o build/oracle.o
$CXX $COVERAGE_FLAGS build/oracle.o build/test/*.o -lsqlite3 -lpthread -o build/oracle
