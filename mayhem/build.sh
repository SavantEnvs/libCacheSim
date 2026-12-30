#!/usr/bin/env bash
#
# mayhem/build.sh — build libCacheSim (sanitized + SanCov) and its fuzz harnesses, plus the
# project's own test suite with normal flags. Re-runnable and offline (all deps come from apt).
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"

# ---- 1) the library, instrumented: sanitizers + SanCov (fuzzer-no-link) + DWARF 3 ----
# Alignment checks are off, as upstream's own fuzz build does: the binary readers load fields of
# packed on-disk records in place (CMakeLists.txt, ENABLE_FUZZING). Everything else stays halting.
FUZZ_FLAGS="$SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS"
B=_build_mayhem_fuzz
# leak detection off in the CLI executables too (mayhem/lsan_off.cc, rules: LSan off at build time)
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o /tmp/lsan_off.o
cmake -S . -B "$B" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo -DCMAKE_C_FLAGS_RELWITHDEBINFO="-O1" -DCMAKE_CXX_FLAGS_RELWITHDEBINFO="-O1" \
  -DCMAKE_C_FLAGS="$FUZZ_FLAGS" -DCMAKE_CXX_FLAGS="$FUZZ_FLAGS" \
  -DCMAKE_EXE_LINKER_FLAGS="/tmp/lsan_off.o" \
  -DENABLE_TESTS=OFF -DBUILD_SHARED_LIBS=OFF -DLOG_LEVEL=error
cmake --build "$B" -j"$MAYHEM_JOBS" --target libCacheSim traceAnalyzer
# traceAnalyzer is a file-input target (@@): a sanitized copy next to the harnesses
cp "$(find "$SRC/$B" -type f -name traceAnalyzer -perm -u+x | head -1)" "$SRC/traceAnalyzer"
LIB="$SRC/$B/liblibCacheSim.a"
[ -f "$LIB" ] || LIB="$(find "$SRC/$B" -name 'liblibCacheSim.a' | head -1)"

INC="-I$SRC/libCacheSim/include -I$SRC/libCacheSim/utils/include -I$SRC/libCacheSim -I$SRC/$B/libCacheSim/include $(pkg-config --cflags glib-2.0)"
LIBS="$LIB $(pkg-config --libs glib-2.0) -lzstd -lm -ldl -lpthread"

# ---- 2) harnesses: fuzzer binary + standalone reproducer, leak sanitizer switched off ----
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o /tmp/standalone_main.o

build_harness() { # <name> <source>
  local name="$1" srcf="$2"
  $CC $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1 $INC -c "$srcf" -o "/tmp/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "/tmp/$name.o" /tmp/lsan_off.o $LIBS -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "/tmp/$name.o" /tmp/standalone_main.o /tmp/lsan_off.o $LIBS -o "$SRC/$name-standalone"
}
build_harness_cxx() { # <name> <source>   C++ harness (links the C++ library parts too)
  local name="$1" srcf="$2"
  $CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1 -std=c++17 $INC -c "$srcf" -o "/tmp/$name.o"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE "/tmp/$name.o" /tmp/lsan_off.o $LIBS -o "$SRC/$name"
  $CXX $SANITIZER_FLAGS $DEBUG_FLAGS "/tmp/$name.o" /tmp/standalone_main.o /tmp/lsan_off.o $LIBS -o "$SRC/$name-standalone"
}
build_harness fuzz_traceReader  "$SRC/test/fuzz/fuzz_traceReader.c"
build_harness fuzz_traceFormats "$SRC/mayhem/fuzz_traceFormats.c"
build_harness fuzz_cacheSim     "$SRC/mayhem/fuzz_cacheSim.c"
build_harness_cxx fuzz_profiler      "$SRC/mayhem/fuzz_profiler.cpp"
# traceUtils: in-process harnesses; traceConv's converter is compiled in from the CLI's sources
UTILS="$SRC/libCacheSim/bin/traceUtils"
$CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1 -std=c++17 $INC -I"$UTILS" -c "$UTILS/traceConvLCS.cpp" -o /tmp/traceConvLCS.o
$CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1 -std=c++17 $INC -I"$UTILS" -c "$UTILS/utils.cpp" -o /tmp/traceUtilsMisc.o
build_harness_cxx traceUtils_lcpPrint "$SRC/mayhem/fuzz_lcpPrint.cpp"
$CXX $SANITIZER_FLAGS -fsanitize=fuzzer-no-link -fno-sanitize=alignment $DEBUG_FLAGS -O1 -std=c++17 $INC -I"$UTILS" -c "$SRC/mayhem/fuzz_traceConv.cpp" -o /tmp/traceUtils_conv.o
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS $LIB_FUZZING_ENGINE /tmp/traceUtils_conv.o /tmp/traceConvLCS.o /tmp/traceUtilsMisc.o /tmp/lsan_off.o $LIBS -o "$SRC/traceUtils_conv"
$CXX $SANITIZER_FLAGS $DEBUG_FLAGS /tmp/traceUtils_conv.o /tmp/traceConvLCS.o /tmp/traceUtilsMisc.o /tmp/standalone_main.o /tmp/lsan_off.o $LIBS -o "$SRC/traceUtils_conv-standalone"

# ---- 3) the test suite + CLI, normal flags, separate build dir (gitignored via *_build*) ----
T=_build_mayhem_test
cmake -S . -B "$T" -G Ninja -DCMAKE_BUILD_TYPE=Release -DENABLE_TESTS=ON -DBUILD_SHARED_LIBS=OFF \
  -DCMAKE_C_FLAGS="$COVERAGE_FLAGS" -DCMAKE_CXX_FLAGS="$COVERAGE_FLAGS"
cmake --build "$T" -j"$MAYHEM_JOBS"
