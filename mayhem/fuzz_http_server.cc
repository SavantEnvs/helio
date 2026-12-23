// Fuzzes helio's HTTP request handling (util/http/http_handler.cc): HttpConnection::ParseFromBuffer,
// which parses pipelined requests with Beast, splits the target into path and query, runs the
// authorization hook, the built-in root/favicon handler and the registered callbacks, and writes the
// responses to a real epoll socket whose peer is drained by another fiber.
#include <cstdint>
#include <string>

#include "mayhem/fiber_env.h"
#include "util/http/http_handler.h"

using namespace util;
using namespace util::fb2;
namespace h2 = boost::beast::http;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  mayhem::StartProactor();
  return 0;
}

namespace {

void Echo(const http::QueryArgs& args, HttpContext* cntx) {
  h2::response<h2::string_body> resp{h2::status::ok, 11};
  resp.set(h2::field::content_type, "text/plain");
  for (const auto& [k, v] : args)
    resp.body().append(k).append("=").append(v).append("\n");
  cntx->Invoke(std::move(resp));
}

void EchoBody(const http::QueryArgs&, HttpListenerBase::RequestType&& req, HttpContext* cntx) {
  h2::response<h2::string_body> resp{h2::status::ok, req.version()};
  resp.body() = std::move(req.body());
  cntx->Invoke(std::move(resp));
}

void Run(ProactorBase* p, const uint8_t* data, size_t size) {
  HttpListener<> listener;
  listener.RegisterCb("/echo", Echo);
  listener.RegisterCb("/body", EchoBody);
  listener.set_resource_prefix("/res");
  listener.SetAuthFunctorWithQuery([](std::string_view path, const http::QueryArgs&,
                                      std::string_view user, std::string_view pass) {
    return path != "/echo" || user.empty() || pass != "x";
  });

  mayhem::SocketPair sp(p);
  EpollSocket* peer = sp.b.get();
  Fiber drain([peer] {
    uint8_t buf[4096];
    while (true) {
      auto r = peer->Recv(io::MutableBytes{buf, sizeof buf}, 0);
      if (!r || *r == 0)
        break;
    }
  });

  HttpConnection conn(&listener);
  conn.SetSocket(sp.a.release());
  std::error_code ec = conn.ParseFromBuffer(io::Bytes{data, size});
  (void)ec;
  std::ignore = conn.socket()->Close();
  drain.Join();
  std::ignore = peer->Close();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;
  ProactorBase* p = mayhem::StartProactor();
  p->Await([&] { Run(p, data, size); });
  return 0;
}
