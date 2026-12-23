#!/usr/bin/env bash
#
# mayhem/build.sh — builds helio's untrusted-input parsers (URL/query decoding, flit varints, line
# reader + INI parser) into libFuzzer harnesses, their -standalone reproducers, and a functional
# self-test. Compiles the needed helio sources directly (no fibers/io_uring/network dependencies).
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
OUT="$SRC/build-mayhem"              # upstream's .gitignore ignores build-*
mkdir -p "$OUT/fuzz" "$OUT/test" "$OUT/net" "$OUT/net-test"

EXPECTED_INC=/opt/toolchains/deps/expected-lite/include
ABSL=/opt/toolchains/deps/abseil-cpp
INCS="-I$SRC -I$EXPECTED_INC -isystem $ABSL/include"
ABSL_LIBS="-Wl,--start-group $(find $ABSL/lib -name 'libabsl_*.a' | sort) -Wl,--end-group -lpthread"
# Boost 1.83 beast/http/impl/field.ipp uses std::uint32_t without including <cstdint>.
STD="-std=c++20 -include cstdint"

# helio sources under test (shared by harnesses and the self-test)
LIB_SRCS="strings/escaping.cc util/http/http_common.cc io/line_reader.cc io/io.cc base/io_buf.cc"

# The fiber / socket / HTTP / TLS harnesses need helio's real runtime, compiled from the same sources
# CMake builds (base, io, strings, fibers2 with epoll+uring, http_*, tls_lib), minus tests and
# mains. Dependencies: Boost, c-ares, OpenSSL, xxhash from apt; liburing 2.15 (as upstream pins; Debian's is too old) under deps/; Beast and asio are
# compiled once in prebuilt_beast.cc / prebuilt_asio.cc as upstream's cmake/boost.cmake does.
NET_SRCS="base/cpu_features.cc base/hash.cc base/histogram.cc base/init.cc base/logging.cc
  base/file_log_sink.cc base/proc_util.cc base/pthread_utils.cc base/varz_node.cc base/cuckoo_map.cc
  base/io_buf.cc base/rate_limiter.cc base/segment_pool.cc
  io/buffered_reader.cc io/file.cc io/file_util.cc io/io.cc io/line_reader.cc io/proc_reader.cc io/zstd_sinksource.cc
  strings/escaping.cc strings/human_readable.cc
  util/fibers/fibers.cc util/fibers/proactor_base.cc util/fibers/synchronization.cc
  util/fibers/fiber_file.cc util/fibers/epoll_proactor.cc util/fibers/epoll_socket.cc
  util/fibers/park.cc util/fibers/pool.cc util/fibers/accept_server.cc
  util/fibers/fiber_socket_base.cc util/fibers/listener_interface.cc util/fibers/prebuilt_asio.cc
  util/fibers/proactor_pool.cc util/fibers/stacktrace.cc util/fibers/varz.cc
  util/fibers/fiberqueue_threadpool.cc util/fibers/dns_resolve.cc
  util/fibers/uring_proactor.cc util/fibers/uring_socket.cc util/fibers/uring_file.cc
  util/fibers/detail/scheduler.cc util/fibers/detail/fiber_interface.cc util/fibers/detail/wait_queue.cc
  util/http/encoding.cc util/http/http_common.cc util/http/http_status_code.cc util/http/prebuilt_beast.cc
  util/http/http_handler.cc util/http/status_page.cc util/http/profilez_handler.cc
  util/http/http_client.cc util/http/https_client_pool.cc
  util/tls/tls_engine.cc util/tls/tls_socket.cc util/tls/tls_socket_async.cc util/tls/iovec_utils.cc"
URING=/opt/toolchains/deps/liburing
NET_LIBS="$URING/lib/liburing.a -lboost_context -lcares -lssl -lcrypto -lxxhash -lzstd -lrt -lresolv"
# NDEBUG_SANITIZER: abseil headers add hash-table generation fields under ASan, but deps/abseil is built
# without ASan (deps stay uninstrumented); this documented abseil switch keeps the two layouts equal.
NET_DEFS="-I$URING/include -DNDEBUG_SANITIZER -DUSE_ABSL_LOG=1 -DBOOST_BEAST_SEPARATE_COMPILATION -DBOOST_ASIO_SEPARATE_COMPILATION"
# upstream links absl's log flags/initializer with --whole-archive (their registrars are static inits)
NET_ABSL_LIBS="-Wl,--whole-archive $(find $ABSL/lib -name 'libabsl_log_flags.a' -o -name 'libabsl_log_initialize.a') -Wl,--no-whole-archive $ABSL_LIBS"

build_net_objs() {  # <dir> <flags...> ; echo object list
  local dir="$1"; shift
  local objs=""
  for f in $NET_SRCS; do
    o="$dir/$(echo "$f" | tr / _).o"
    objs="$objs $o"
    echo "$f $o"
  done > "$dir/jobs.txt"
  xargs -P "$MAYHEM_JOBS" -L1 bash -c '$0 -std=c++20 -include cstdint '"$NET_DEFS"' '"$*"' '"$INCS"' -c "$SRC/$1" -o "$2"' "$CXX" < "$dir/jobs.txt" >&2
  echo "$objs"
}


build_objs() {  # <dir> <flags...> ; echo object list
  local dir="$1"; shift
  local objs=""
  for f in $LIB_SRCS; do
    o="$dir/$(echo "$f" | tr / _).o"
    $CXX $STD "$@" $INCS -c "$SRC/$f" -o "$o"
    objs="$objs $o"
  done
  echo "$objs"
}

# 1) project sources, sanitized, DWARF 3
# fuzzer-no-link gives the project objects SanCov coverage instrumentation (else Mayhem records 0 edges)
FUZZ_FLAGS="$SANITIZER_FLAGS $DEBUG_FLAGS -O1 -fsanitize=fuzzer-no-link"
FUZZ_OBJS=$(build_objs "$OUT/fuzz" $FUZZ_FLAGS)
$CXX $STD $FUZZ_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/fuzz/lsan_off.o"
$CC $SANITIZER_FLAGS $DEBUG_FLAGS -c "$STANDALONE_FUZZ_MAIN" -o "$OUT/fuzz/standalone_main.o"

# 2) harnesses: fuzzer + standalone
# flit.h is header-only, so its code is compiled into fuzz_flit.o. Its decoders build their masks with
# `(1ULL << index * 8) - 1`, a shift by the full type width on every valid 8-octet (64-bit) and 4-octet
# (32-bit) encoding. UBSan's shift-exponent check would halt on nearly every input, so it is relaxed on
# this one TU only. ASan and the rest of UBSan stay halting, and the harness's round-trip checks still
# abort on a wrongly decoded value.
flags_for() { [ "$1" = fuzz_flit ] && echo "-fno-sanitize=shift-exponent" || true; }

for h in fuzz_url fuzz_flit fuzz_ini; do
  $CXX $STD $FUZZ_FLAGS $(flags_for "$h") $INCS -c "$SRC/mayhem/$h.cc" -o "$OUT/fuzz/$h.o"
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$OUT/fuzz/$h.o" $FUZZ_OBJS "$OUT/fuzz/lsan_off.o" $ABSL_LIBS -o "$SRC/$h"
  $CXX $FUZZ_FLAGS "$OUT/fuzz/$h.o" $FUZZ_OBJS "$OUT/fuzz/lsan_off.o" "$OUT/fuzz/standalone_main.o" $ABSL_LIBS -o "$SRC/$h-standalone"
done

# 2b) harnesses over the full runtime (sockets, HTTP server/client, TLS engine)
NET_OBJS=$(build_net_objs "$OUT/net" $FUZZ_FLAGS)
for h in fuzz_socket fuzz_http_server fuzz_http_client fuzz_tls; do
  $CXX $STD $NET_DEFS $FUZZ_FLAGS $INCS -c "$SRC/mayhem/$h.cc" -o "$OUT/net/$h.o"
  $CXX $FUZZ_FLAGS $LIB_FUZZING_ENGINE "$OUT/net/$h.o" $NET_OBJS "$OUT/fuzz/lsan_off.o" $NET_ABSL_LIBS $NET_LIBS -o "$SRC/$h"
  $CXX $FUZZ_FLAGS "$OUT/net/$h.o" $NET_OBJS "$OUT/fuzz/lsan_off.o" "$OUT/fuzz/standalone_main.o" $NET_ABSL_LIBS $NET_LIBS -o "$SRC/$h-standalone"
done

# 3) functional self-test with the project's NORMAL flags (no sanitizers)
TEST_OBJS=$(build_objs "$OUT/test" -O1 $COVERAGE_FLAGS)
$CXX $STD -O1 $COVERAGE_FLAGS $INCS "$SRC/mayhem/selftest.cc" $TEST_OBJS $COVERAGE_FLAGS $ABSL_LIBS -o "$SRC/helio_selftest"

# 4) same for the runtime pieces: project's NORMAL flags, no sanitizers
NET_TEST_OBJS=$(build_net_objs "$OUT/net-test" -O1 $COVERAGE_FLAGS)
$CXX $STD $NET_DEFS -O1 $COVERAGE_FLAGS $INCS "$SRC/mayhem/net_selftest.cc" $NET_TEST_OBJS $COVERAGE_FLAGS $NET_ABSL_LIBS $NET_LIBS -o "$SRC/helio_net_selftest"

# 5) upstream's own gtest suite: the `helio_cxx_test(... LABELS CI)` targets of the CMakeLists (ci.yml runs
# `ctest -L CI`), compiled with the project's NORMAL flags (no sanitizers) against the same runtime objects
# and upstream's base/gtest_main.cc, as helio_cxx_test in cmake/internal.cmake does. gtest, gmock and
# benchmark come from apt. test.sh only runs the binaries.
# azure_creds_provider_test is built from azure.cc and storage.cc (azure_lib), with pugixml and rapidjson from
# apt. Left out: aws_creds_provider_test and s3_storage_test, because util/cloud/aws is only added under
# WITH_AWS_CLOUD (upstream removed the AWS SDK in #705) and the tests need MinIO / AWS credentials.
UP="$OUT/upstream"; mkdir -p "$UP"
UPSTREAM_TESTS="base/abseil_test base/cuckoo_map_test base/cxx_test base/expected_test base/flit_test
  base/hash_test base/histogram_test base/io_buf_test base/mpmc_bounded_queue_test
  base/mpsc_intrusive_queue_test base/rate_limiter_test base/ring_buffer_test base/spinlock_test
  base/string_view_sso_test base/pmr/arena_test base/pmr/pod_array_test
  io/io_test io/buffered_reader_test io/file_test io/proc_reader_test strings/strings_test
  util/accept_server_test util/fibers/fibers_test util/fibers/event_count_test
  util/fibers/fiber_socket_test util/fibers/uring_file_test util/http/http_handler_test
  util/tls/tls_engine_test util/tls/tls_socket_test util/cloud/platform_info_test
  util/cloud/azure/azure_creds_provider_test"
# cmake/expected holds the tweak header upstream puts on TRDP::expected's include path
UP_FLAGS="$STD $NET_DEFS -O1 $COVERAGE_FLAGS -I$SRC/cmake/expected $INCS"
$CXX $UP_FLAGS -c "$SRC/base/gtest_main.cc" -o "$UP/gtest_main.o"
build_upstream_test() {  # <path/name without .cc>
  local t="$1" n; n=$(basename "$1")
  local defs=() extra=()
  case "$n" in
    tls_socket_test) defs=(-DTEST_CERT_PATH="\"$SRC/util/tls/certificates\"" -DDF_TESTING) ;;
    platform_info_test) extra=("$UP/cloud_utils.o" "$UP/cloud_platform_info.o") ;;
    azure_creds_provider_test) extra=("$UP/azure_azure.o" "$UP/azure_storage.o" "$UP/cloud_utils.o" -lpugixml) ;;
    arena_test) extra=("$UP/pmr_arena.o") ;;
  esac
  $CXX $UP_FLAGS "${defs[@]}" -D_TEST_BASE_FILE_="\"$n.cc\"" -c "$SRC/$t.cc" -o "$UP/$n.o"
  $CXX -O1 $COVERAGE_FLAGS "$UP/$n.o" "${extra[@]}" "$UP/gtest_main.o" $NET_TEST_OBJS \
      $NET_ABSL_LIBS $NET_LIBS -lgmock -lgtest -lbenchmark -o "$UP/$n"
}
$CXX $UP_FLAGS -c "$SRC/base/pmr/arena.cc" -o "$UP/pmr_arena.o"
$CXX $UP_FLAGS -c "$SRC/util/cloud/utils.cc" -o "$UP/cloud_utils.o"
$CXX $UP_FLAGS -c "$SRC/util/cloud/platform_info.cc" -o "$UP/cloud_platform_info.o"
$CXX $UP_FLAGS -c "$SRC/util/cloud/azure/azure.cc" -o "$UP/azure_azure.o"
$CXX $UP_FLAGS -c "$SRC/util/cloud/azure/storage.cc" -o "$UP/azure_storage.o"
export -f build_upstream_test
export UP UP_FLAGS SRC CXX COVERAGE_FLAGS NET_TEST_OBJS NET_ABSL_LIBS NET_LIBS
printf '%s\n' $UPSTREAM_TESTS | xargs -P "$MAYHEM_JOBS" -I{} bash -c 'build_upstream_test {}'
# file_test reads its fixture from <binary>.runfiles/ (cxx_link's DATA in CMake)
mkdir -p "$UP/file_test.runfiles/testdata"
ln -sf "$SRC/io/testdata/ids.txt.zst" "$UP/file_test.runfiles/testdata/ids.txt.zst"
printf '%s\n' $UPSTREAM_TESTS | xargs -n1 basename > "$UP/list.txt"
