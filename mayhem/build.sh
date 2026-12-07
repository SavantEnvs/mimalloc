#!/usr/bin/env bash
# mayhem/build.sh — build mimalloc's fuzz harnesses and its functional tests.
# mimalloc has no dependencies; src/static.c is upstream's single-translation-unit build of the
# whole library, so every configuration below compiles it once into an object under out/mayhem
# (gitignored by upstream's `out/`), then links harnesses against it. Re-runnable and offline.
set -euo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=$(cd "$(dirname "$0")/.." && pwd)}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
O="$SRC/out/mayhem"
mkdir -p "$O/obj" "$O/test"

# MI_DEBUG=2: upstream's debug checks (internal asserts, padding + double-free detection).
# MI_TRACK_ASAN=1 (upstream's -DMI_TRACK=ASAN): mimalloc poisons free/unallocated memory for ASan,
# so overflows inside mimalloc pages are reported. Only valid when ASan is in the flag set.
MI_DEFS="-DMI_DEBUG=2"
case " $SANITIZER_FLAGS " in *address*) MI_DEFS="$MI_DEFS -DMI_TRACK_ASAN=1" ;; esac
INC="-I$SRC/include"
FUZZ_CFLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1"

# 1) the library, instrumented for libFuzzer (coverage) and the sanitizers
$CC $FUZZ_CFLAGS -fsanitize=fuzzer-no-link $MI_DEFS $INC -c src/static.c -o "$O/obj/mimalloc-fuzz.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c mayhem/lsan_off.c -o "$O/obj/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$O/obj/standalone_main.o"

# 2) libFuzzer harnesses (+ -standalone reproducers): upstream's test/test-fuzz.c and ours
build_fuzzer() {  # <name> <source>
  local name="$1" src="$2"
  $CC $FUZZ_CFLAGS -fsanitize=fuzzer-no-link $MI_DEFS $INC -I"$SRC/mayhem/harnesses" -c "$src" -o "$O/obj/$name.o"
  $CC $FUZZ_CFLAGS $LIB_FUZZING_ENGINE "$O/obj/$name.o" "$O/obj/mimalloc-fuzz.o" "$O/obj/lsan_off.o" \
      -o "$O/$name" -lpthread
  $CC $FUZZ_CFLAGS "$O/obj/standalone_main.o" "$O/obj/$name.o" "$O/obj/mimalloc-fuzz.o" "$O/obj/lsan_off.o" \
      -fsanitize=fuzzer-no-link -o "$O/$name-standalone" -lpthread
}
build_fuzzer mimalloc-test-fuzz test/test-fuzz.c
build_fuzzer mimalloc-posix mayhem/harnesses/fuzz_posix.c
build_fuzzer mimalloc-threads mayhem/harnesses/fuzz_threads.c
build_fuzzer mimalloc-arena mayhem/harnesses/fuzz_arena.c

# 3) option parsing: options are read from the environment once per process, so this is an AFL
#    (fork-server, one input per process) target built with afl-clang-fast. MI_SECURE stays 0
#    (the default) or most MIMALLOC_* variables would be ignored.
#    -DMI_PRIM_HAS_PROCESS_ATTACH (this object only) drops upstream's constructor(101)
#    mi_process_attach (src/prim/prim.c), which would run mi_process_init -> _mi_options_init and
#    read every MIMALLOC_* variable before main, i.e. before the harness setenv()s the input's
#    options. Without it mimalloc initialises lazily on the harness's first mimalloc call.
AFL_CC="${AFL_CC_BIN:-afl-clang-fast}"
$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $MI_DEFS -DMI_PRIM_HAS_PROCESS_ATTACH $INC -c src/static.c -o "$O/obj/mimalloc-afl.o"
$AFL_CC $SANITIZER_FLAGS $DEBUG_FLAGS -O1 $MI_DEFS $INC mayhem/harnesses/fuzz_options.c \
    "$O/obj/mimalloc-afl.o" "$O/obj/lsan_off.o" -o "$O/mimalloc-options" -lpthread

# 4) upstream's functional tests, NORMAL flags, no sanitizers: every test CMakeLists.txt registers
#    with add_test on a default Linux build (static lib, MI_PROFILE on): api api-fill arena bitmap
#    secure stress-heaps stress-subprocs stress profile pprof fork. The -D defines are the ones
#    CMakeLists.txt adds on Linux (MI_HAS_UNISTDH, MI_HAS_EXECINFOH: backtrace() for the profilers).
TEST_DEFS="-DMI_HAS_UNISTDH=1 -DMI_HAS_EXECINFOH=1"
for t in api api-fill arena bitmap secure stress-heaps stress-subprocs stress profile pprof fork; do
  $CC -O2 $COVERAGE_FLAGS $TEST_DEFS $INC "test/test-$t.c" src/static.c -o "$O/test/test-$t" -lpthread $COVERAGE_FLAGS
done
echo "build.sh: done"
ls -l "$O"
