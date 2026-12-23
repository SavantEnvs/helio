// Known-answer functional tests for the helio parsers that the fuzz targets exercise.
// Built by build.sh with the project's normal flags and run by test.sh. Prints "SELFTEST passed=N failed=M".
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

#include "base/flit.h"
#include "io/line_reader.h"
#include "util/http/http_common.h"

namespace strings {
void AppendUrlEncoded(const std::string_view src, std::string* dest);
bool AppendUrlDecoded(const std::string_view src, std::string* dest);
}  // namespace strings

static int passed = 0, failed = 0;
#define CHECK_T(cond)                                                \
  do {                                                               \
    if (cond) {                                                      \
      ++passed;                                                      \
    } else {                                                         \
      ++failed;                                                      \
      std::fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond); \
    }                                                                \
  } while (0)

static std::string Decode(std::string_view s, bool* ok = nullptr) {
  std::string out;
  bool r = strings::AppendUrlDecoded(s, &out);
  if (ok)
    *ok = r;
  return out;
}

int main() {
  // URL coding
  CHECK_T(Decode("a%20b%2Fc") == "a b/c");
  CHECK_T(Decode("plain") == "plain");
  bool ok = true;
  Decode("%zz", &ok);
  CHECK_T(!ok);
  Decode("abc%4", &ok);
  CHECK_T(!ok);
  std::string enc;
  strings::AppendUrlEncoded("a b/c?", &enc);
  CHECK_T(enc == "a%20b%2Fc%3F");

  // Request target / query splitting
  auto qp = util::http::ParseQuery("/path?x=1&y=2");
  CHECK_T(qp.first == "/path");
  CHECK_T(qp.second == "x=1&y=2");
  auto args = util::http::SplitQuery(qp.second);
  CHECK_T(args.size() == 2);
  CHECK_T(args.size() == 2 && args[0].first == "x" && args[0].second == "1");
  CHECK_T(args.size() == 2 && args[1].first == "y" && args[1].second == "2");
  CHECK_T(util::http::ParseQuery("/only").second.empty());

  // flit varints
  uint8_t buf[16] = {0};
  CHECK_T(base::flit::Encode64(1, buf) == 1 && buf[0] == 0x03);
  CHECK_T(base::flit::Encode64(300, buf) == 2 && buf[0] == 0xB2 && buf[1] == 0x04);
  uint64_t v = 0;
  CHECK_T(base::flit::Parse64Safe(buf, buf + 2, &v) == 2 && v == 300);
  CHECK_T(base::flit::Parse64Safe(buf, buf + 1, &v) == 0);  // truncated input is rejected
  uint64_t big = 0x0123456789abcdefULL;
  unsigned n = base::flit::Encode64(big, buf);
  CHECK_T(n == 9 && buf[0] == 0);
  CHECK_T(base::flit::Parse64Safe(buf, buf + n, &v) == 9 && v == big);

  // Line reader
  {
    io::BytesSource src(std::string_view("a\r\nb\n\nc"));
    io::LineReader lr(&src, DO_NOT_TAKE_OWNERSHIP);
    std::string_view line;
    std::string scratch;
    std::string got;
    while (lr.Next(&line, &scratch)) {
      got += std::string(line) + "|";
    }
    CHECK_T(got == "a|b||c|");
  }

  // INI parser
  {
    io::BytesSource src(std::string_view("[s]\na=b\n; comment\nx = y # tail\n[t]\nk=v\n"));
    auto res = io::ini::Parse(&src, DO_NOT_TAKE_OWNERSHIP);
    CHECK_T(res.has_value());
    if (res) {
      CHECK_T((*res)["s"]["a"] == "b");
      CHECK_T((*res)["s"]["x"] == "y");
      CHECK_T((*res)["t"]["k"] == "v");
      CHECK_T(res->size() == 2);
    }
  }

  std::printf("SELFTEST passed=%d failed=%d\n", passed, failed);
  return failed == 0 ? 0 : 1;
}
