// Known-answer functional tests for the helio runtime pieces the socket / HTTP / TLS fuzz targets drive:
// epoll sockets, HttpConnection request handling, http::Client response parsing and the TLS engine.
// Built by build.sh with the project's normal flags and run by test.sh. Prints "SELFTEST passed=N failed=M".
#include <openssl/ssl.h>

#include <cstdio>
#include <string>

#include "mayhem/fiber_env.h"
#include "util/http/http_client.h"
#include "util/http/http_handler.h"
#include "util/tls/tls_engine.h"

using namespace util;
using namespace util::fb2;
namespace h2 = boost::beast::http;

static int passed = 0, failed = 0;
#define CHECK_T(cond)                                                          \
  do {                                                                         \
    if (cond) {                                                                \
      ++passed;                                                                \
    } else {                                                                   \
      ++failed;                                                                \
      std::fprintf(stderr, "FAILED %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
    }                                                                          \
  } while (0)

static std::string ReadSome(EpollSocket* s) {
  char buf[4096];
  auto r = s->Recv(io::MutableBytes{reinterpret_cast<uint8_t*>(buf), sizeof buf}, 0);
  return r ? std::string(buf, *r) : std::string();
}

static void WriteAll(EpollSocket* s, std::string_view d) {
  while (!d.empty()) {
    iovec v{const_cast<char*>(d.data()), d.size()};
    auto r = s->WriteSome(&v, 1);
    if (!r)
      return;
    d.remove_prefix(*r);
  }
}

struct TestClient : public http::Client {
  using http::Client::Client;
  void Attach(FiberSocketBase* s) {
    socket_.reset(s);
  }
};

static void TestSocket(ProactorBase* p) {
  mayhem::SocketPair sp(p);
  WriteAll(sp.b.get(), "hello");
  CHECK_T(ReadSome(sp.a.get()) == "hello");
  CHECK_T(sp.a->IsOpen());
  CHECK_T(!sp.a->Shutdown(SHUT_RDWR));
  CHECK_T(!sp.a->IsOpen());
  CHECK_T(!sp.a->Close());
  std::ignore = sp.b->Close();
  // peer closed: Recv reports EOF as 0 bytes
  mayhem::SocketPair sp2(p);
  std::ignore = sp2.b->Close();
  char c;
  auto r = sp2.a->Recv(io::MutableBytes{reinterpret_cast<uint8_t*>(&c), 1}, 0);
  CHECK_T(r && *r == 0);
  std::ignore = sp2.a->Close();
}

static void Echo(const http::QueryArgs& args, HttpContext* cntx) {
  h2::response<h2::string_body> resp{h2::status::ok, 11};
  for (const auto& [k, v] : args)
    resp.body().append(k).append("=").append(v).append(";");
  cntx->Invoke(std::move(resp));
}

static std::string ServeOne(ProactorBase* p, HttpListener<>* l, std::string_view request) {
  mayhem::SocketPair sp(p);
  EpollSocket* peer = sp.b.get();
  HttpConnection conn(l);
  conn.SetSocket(sp.a.release());
  std::error_code ec = conn.ParseFromBuffer(io::Bytes{reinterpret_cast<const uint8_t*>(request.data()),
                                                      request.size()});
  CHECK_T(!ec);
  std::string out = ReadSome(peer);
  std::ignore = conn.socket()->Close();
  std::ignore = peer->Close();
  return out;
}

static void TestHttpServer(ProactorBase* p) {
  HttpListener<> l;
  l.RegisterCb("/echo", Echo);
  std::string r = ServeOne(p, &l, "GET /echo?a=b&c=d HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK_T(r.rfind("HTTP/1.1 200 OK", 0) == 0);
  CHECK_T(r.size() >= 8 && r.compare(r.size() - 8, 8, "a=b;c=d;") == 0);
  r = ServeOne(p, &l, "GET /missing HTTP/1.1\r\nHost: x\r\n\r\n");
  CHECK_T(r.rfind("HTTP/1.1 401", 0) == 0);
  // pipelined requests are answered in order
  r = ServeOne(p, &l, "GET /echo?x=1 HTTP/1.1\r\n\r\nGET /echo?y=2 HTTP/1.1\r\n\r\n");
  CHECK_T(r.find("x=1;") != std::string::npos && r.find("y=2;") > r.find("x=1;"));
}

static void TestHttpClient(ProactorBase* p) {
  mayhem::SocketPair sp(p);
  EpollSocket* peer = sp.b.get();
  TestClient client(p);
  client.Attach(sp.a.release());
  WriteAll(peer, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello");
  http::Client::Response resp;
  auto ec = client.Recv(&resp);
  CHECK_T(!ec);
  CHECK_T(resp.result_int() == 200);
  CHECK_T(boost::beast::buffers_to_string(resp.body().data()) == "hello");
  CHECK_T(client.IsConnected());
  // a truncated reply is an error and leaves the client disconnected; Shutdown must then be a no-op
  WriteAll(peer, "HTTP/1.1 200 OK\r\nContent-Length: 50\r\n\r\nshort");
  std::ignore = peer->Close();
  http::Client::Response resp2;
  CHECK_T(client.Recv(&resp2));
  CHECK_T(!client.IsConnected());
  client.Shutdown();
}

static void TestTls() {
  SSL_CTX* ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_min_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);
  SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, nullptr);
  SSL_CTX_set_security_level(ctx, 0);
  CHECK_T(SSL_CTX_set_cipher_list(ctx, "ADH") == 1);
  tls::Engine cl(ctx), sv(ctx);
  SSL_CTX_free(ctx);
  CHECK_T(SSL_set_dh_auto(sv.native_handle(), 1) == 1);  // anonymous DH needs server parameters

  auto pump = [](tls::Engine* from, tls::Engine* to) {
    while (from->OutputPending() > 0) {
      auto out = from->PeekOutputBuf();
      auto in = to->PeekInputBuf();
      size_t n = std::min(out.size(), in.size());
      if (n == 0)
        break;
      memcpy(in.data(), out.data(), n);
      to->CommitInput(n);
      from->ConsumeOutputBuf(n);
    }
  };
  bool c_done = false, s_done = false;
  for (int i = 0; i < 50 && !(c_done && s_done); ++i) {
    if (!c_done) {
      int rc = cl.Handshake(tls::Engine::CLIENT);
      c_done = rc == 1;
    }
    pump(&cl, &sv);
    if (!s_done) {
      int rc = sv.Handshake(tls::Engine::SERVER);
      s_done = rc == 1;
    }
    pump(&sv, &cl);
  }
  CHECK_T(c_done && s_done);
  const uint8_t msg[] = "ping over tls";
  CHECK_T(cl.Write(tls::Engine::Buffer{msg, sizeof msg - 1}) == int(sizeof msg - 1));
  pump(&cl, &sv);
  uint8_t buf[64];
  int n = sv.Read(buf, sizeof buf);
  CHECK_T(n == int(sizeof msg - 1) && memcmp(buf, msg, n) == 0);
}

int main() {
  ProactorBase* p = mayhem::StartProactor();
  p->Await([&] {
    TestSocket(p);
    TestHttpServer(p);
    TestHttpClient(p);
  });
  TestTls();
  std::printf("SELFTEST passed=%d failed=%d\n", passed, failed);
  return failed == 0 ? 0 : 1;
}
