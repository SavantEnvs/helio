// Fuzzes helio's flit varint decoder (base/flit.h) and checks encode/decode round trips.
//
// Known upstream bug, already reported by Mayhem (savantenvs/helio fuzz-flit run 1): the decoders build
// their mask as `(1ULL << index * 8) - 1` (and `(T(1) << index * 8) - 1` in ParseT), which shifts by the
// full type width for the 8-octet 64-bit form and the 4-octet 32-bit form, so those valid encodings
// decode to 0 on x86. That one bug fires on a large share of all inputs and would mask everything else,
// so build.sh relaxes UBSan's shift-exponent check on this TU, and the value assertions below leave out
// exactly those two lengths (kBroken64 / kBroken32). The decoders still run on every input under ASan.
#include <cstdint>
#include <cstdlib>
#include <cstring>

#include "base/flit.h"

namespace {
constexpr unsigned kBroken64 = 8;  // 8-octet 64-bit flit: shift by 64
constexpr unsigned kBroken32 = 4;  // 4-octet 32-bit flit: shift by 32
}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;

  // Bounds-checked decoder on the raw, exactly-sized input ("Returns 0 if the input is invalid").
  uint64_t v = 0;
  unsigned n = base::flit::Parse64Safe(data, data + size, &v);
  if (n > size || n > 9)
    abort();

  // Parse64Fast / ParseT "assume that the input is valid, i.e. the data was encoded by flit" and need
  // 8 readable bytes (flit.h), so they only run on what Parse64Safe accepted, over a padded copy.
  if (n != 0) {
    uint8_t padded[16] = {0};
    memcpy(padded, data, n);
    uint64_t fast64 = 0;
    unsigned n64 = base::flit::Parse64Fast(padded, &fast64);
    unsigned len64 = base::flit::ParseLengthT<uint64_t>(padded);
    if (n64 != n || len64 != n)
      abort();
    if (n != kBroken64 && fast64 != v)  // a valid safe parse must agree with the fast one
      abort();
    // A 64-bit flit of at most 4 octets decodes the same as a 32-bit one (the 5-octet forms differ).
    if (n <= 4) {
      uint32_t fast32 = 0;
      if (base::flit::ParseT<uint32_t>(padded, &fast32) != n)
        abort();
      if (n != kBroken32 && fast32 != v)
        abort();
    }
    // Re-encoding the decoded value never takes more bytes than the input did.
    uint8_t re[16];
    if (n != kBroken64 && base::flit::Encode64(v, re) > n)
      abort();
  }

  // Round trip: encode the first 8 input bytes (as 64 and 32 bit values) and decode again.
  uint64_t x = 0;
  memcpy(&x, data, size < 8 ? size : 8);
  uint8_t buf[16] = {0};
  unsigned en = base::flit::Encode64(x, buf);
  // EncodingLength sizes the destination buffer ("Requires at least EncodeLength(v) bytes in dest"), so
  // it may overestimate (it says 10 for values >= 2^63, which encode in 9) but never underestimate.
  if (en > base::flit::EncodingLength(x))
    abort();
  uint64_t back = 0, fback = 0;
  unsigned bn = base::flit::Parse64Safe(buf, buf + en, &back);
  unsigned fn = base::flit::Parse64Fast(buf, &fback);
  if (bn != en || fn != en)
    abort();
  if (en != kBroken64 && (back != x || fback != x))
    abort();

  uint32_t x32 = static_cast<uint32_t>(x);
  memset(buf, 0, sizeof(buf));
  en = base::flit::Encode32(x32, buf);
  uint32_t back32 = 0;
  if (base::flit::ParseT<uint32_t>(buf, &back32) != en)
    abort();
  if (en != kBroken32 && back32 != x32)
    abort();
  return 0;
}
