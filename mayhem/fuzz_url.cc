// Fuzzes helio's URL percent-decoding/encoding and URL/query splitting (HTTP server request targets).
#include <cstdint>
#include <cstdlib>
#include <string>
#include <string_view>

#include "util/http/http_common.h"

namespace strings {
void AppendUrlEncoded(const std::string_view src, std::string* dest);
bool AppendUrlDecoded(const std::string_view src, std::string* dest);
}  // namespace strings

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  std::string_view in(reinterpret_cast<const char*>(data), size);

  // Decoding arbitrary (possibly malformed) percent-encoded text.
  std::string decoded = "prefix";
  strings::AppendUrlDecoded(in, &decoded);

  // Encode -> decode must give back the original bytes.
  std::string enc;
  strings::AppendUrlEncoded(in, &enc);
  std::string dec;
  if (!strings::AppendUrlDecoded(enc, &dec) || dec != in)
    abort();

  // Request target splitting: path ? query, then key=value pairs.
  util::http::QueryParam qp = util::http::ParseQuery(in);
  util::http::QueryArgs args = util::http::SplitQuery(qp.second);
  std::string out;
  for (const auto& kv : args) {
    out.clear();
    strings::AppendUrlDecoded(kv.first, &out);
    strings::AppendUrlDecoded(kv.second, &out);
  }
  return 0;
}
