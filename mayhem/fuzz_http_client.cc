// Fuzzes helio's HTTP client response parsing (util/http/http_client.h/.cc): the bytes are served as
// the peer's reply to Client::Recv / Client::ReadHeader (first byte picks which) on a real epoll socket,
// then Client::Shutdown runs on whatever state the socket was left in (upstream fix 8f9b31fec3 made it
// skip an already invalidated socket). The input is also run through util::http::UrlEncode
// (util/http/encoding.cc), which must only emit unreserved characters and %XX escapes.
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include <boost/beast/http/empty_body.hpp>
#include <boost/beast/http/parser.hpp>

#include "mayhem/fiber_env.h"
#include "util/http/encoding.h"
#include "util/http/http_client.h"

using namespace util;
using namespace util::fb2;
namespace h2 = boost::beast::http;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  mayhem::StartProactor();
  return 0;
}

namespace {

struct TestClient : public http::Client {
  using http::Client::Client;
  void Attach(FiberSocketBase* s) {
    socket_.reset(s);
  }
};

void CheckUrlEncode(std::string_view in) {
  std::string enc = http::UrlEncode(in);
  size_t j = 0;
  for (char c : in) {
    unsigned char u = c;
    if (std::isalnum(u) || (c != 0 && strchr("-_.!'()", c))) {
      if (j >= enc.size() || enc[j++] != c)
        abort();
    } else {
      if (j + 3 > enc.size() || enc[j] != '%')
        abort();
      j += 3;
    }
  }
  if (j != enc.size())
    abort();
}

void Run(ProactorBase* p, const uint8_t* data, size_t size) {
  std::string_view body(reinterpret_cast<const char*>(data) + 1, size - 1);
  CheckUrlEncode(body);

  mayhem::SocketPair sp(p);
  EpollSocket* peer = sp.b.get();
  Fiber writer([peer, body] {
    size_t off = 0;
    while (off < body.size()) {
      iovec v{const_cast<char*>(body.data()) + off, body.size() - off};
      auto r = peer->WriteSome(&v, 1);
      if (!r)
        break;
      off += *r;
    }
    std::ignore = peer->Close();  // EOF after the reply
  });

  TestClient client(p);
  client.Attach(sp.a.release());
  if (data[0] & 1) {
    http::Client::Response resp;
    std::ignore = client.Recv(&resp);
  } else {
    h2::response_parser<h2::empty_body> parser;
    std::ignore = client.ReadHeader(&parser);
  }
  client.Shutdown();
  writer.Join();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;
  ProactorBase* p = mayhem::StartProactor();
  p->Await([&] { Run(p, data, size); });
  return 0;
}
