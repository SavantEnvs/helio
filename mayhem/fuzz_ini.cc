// Fuzzes helio's line reader and INI parser (io/line_reader.cc) over an in-memory source.
#include <cstdint>
#include <string>
#include <string_view>

#include "io/line_reader.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;
  std::string_view body(reinterpret_cast<const char*>(data) + 1, size - 1);
  io::BytesSource src(body);

  if (data[0] & 1) {
    // INI parser (uses LineReader with the default buffer).
    auto res = io::ini::Parse(&src, DO_NOT_TAKE_OWNERSHIP);
    (void)res;
  } else {
    // Line reader with a small buffer and a line length limit, so refills and limits are hit.
    io::LineReader lr(&src, DO_NOT_TAKE_OWNERSHIP, 11 + ((data[0] >> 1) & 7)  /* LineReader::Init CHECKs 10 < buf_log < 28 */);
    if (data[0] & 0x10)
      lr.set_line_len_limit(1 << (4 + ((data[0] >> 5) & 3)));
    std::string_view line;
    std::string scratch;
    while (lr.Next(&line, &scratch)) {
    }
  }
  return 0;
}
