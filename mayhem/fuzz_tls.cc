// Fuzzes helio's TLS engine (util/tls/tls_engine.cc): the bytes are the peer's side of a handshake
// (first byte: 0 = engine is the server and reads a ClientHello, 1 = engine is the client, sends its
// ClientHello and reads a ServerHello), driven the way tls_socket does: feed PeekInputBuf/CommitInput,
// flush PeekOutputBuf/ConsumeOutputBuf, then Read/Write/Shutdown on the established session.
// The context is the one tls_engine_test.cc uses (anonymous DH, no certificate files).
// Bit 1 of the first byte selects a second mode: the bytes are what a TLS client sends to a
// util::tls::TlsSocket server (util/tls/tls_socket.cc) over a real epoll socketpair: Accept() runs the
// handshake, then Recv() reads application data until the peer's EOF or an error. The server context
// uses the repository's test certificate (util/tls/certificates).
#include <openssl/ssl.h>

#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>

#include "mayhem/fiber_env.h"
#include "util/tls/tls_engine.h"
#include "util/tls/tls_socket.h"

using util::tls::Engine;

static SSL_CTX* g_ctx;
static SSL_CTX* g_srv_ctx;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  g_ctx = SSL_CTX_new(TLS_method());
  SSL_CTX_set_min_proto_version(g_ctx, TLS1_2_VERSION);
  SSL_CTX_set_options(g_ctx, SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
  SSL_CTX_set_verify(g_ctx, SSL_VERIFY_NONE, nullptr);
  SSL_CTX_set_security_level(g_ctx, 0);
  if (SSL_CTX_set_cipher_list(g_ctx, "ADH") != 1)
    abort();

  // Server context for the TlsSocket mode (the same set-up as tls_socket_test.cc's SERVER role).
  const char* dir = getenv("HELIO_TLS_CERTS");
  std::string base = dir ? dir : "/mayhem/util/tls/certificates";
  g_srv_ctx = SSL_CTX_new(TLS_server_method());
  if (SSL_CTX_use_PrivateKey_file(g_srv_ctx, (base + "/server-key.pem").c_str(), SSL_FILETYPE_PEM) != 1 ||
      SSL_CTX_use_certificate_chain_file(g_srv_ctx, (base + "/server-cert.pem").c_str()) != 1)
    abort();
  SSL_CTX_set_min_proto_version(g_srv_ctx, TLS1_2_VERSION);
  SSL_CTX_set_options(g_srv_ctx, SSL_OP_DONT_INSERT_EMPTY_FRAGMENTS);
  SSL_CTX_set_dh_auto(g_srv_ctx, 1);
  mayhem::StartProactor();
  return 0;
}

static void RunSocket(util::fb2::ProactorBase* p, const uint8_t* in, size_t left) {
  using namespace util;
  mayhem::SocketPair sp(p);
  fb2::EpollSocket* peer = sp.b.get();
  std::string_view body(reinterpret_cast<const char*>(in), left);
  fb2::Fiber writer([peer, body]() mutable {
    while (!body.empty()) {
      iovec v{const_cast<char*>(body.data()), body.size()};
      auto r = peer->WriteSome(&v, 1);
      if (!r)
        break;
      body.remove_prefix(*r);
    }
    std::ignore = peer->Close();
  });
  tls::TlsSocket ts(sp.a.release());
  ts.InitSSL(g_srv_ctx);
  auto acc = ts.Accept();
  if (acc) {
    uint8_t buf[256];
    for (unsigned i = 0; i < 64; ++i) {
      auto r = ts.Recv(io::MutableBytes{buf, sizeof buf}, 0);
      if (!r || *r == 0)
        break;
    }
  }
  std::ignore = ts.Close();
  writer.Join();
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;
  const bool client = data[0] & 1;
  const uint8_t* in = data + 1;
  size_t left = size - 1;

  if (data[0] & 2) {
    util::fb2::ProactorBase* p = mayhem::StartProactor();
    p->Await([&] { RunSocket(p, in, left); });
    return 0;
  }

  Engine eng(g_ctx);
  if (SSL_set_dh_auto(eng.native_handle(), 1) != 1)  // anonymous DH needs server parameters
    abort();
  auto flush = [&] {
    while (eng.OutputPending() > 0) {
      auto out = eng.PeekOutputBuf();
      if (out.empty())
        break;
      eng.ConsumeOutputBuf(out.size());
    }
  };
  auto feed = [&]() -> bool {
    auto buf = eng.PeekInputBuf();
    size_t n = std::min(buf.size(), left);
    if (n == 0)
      return false;
    memcpy(buf.data(), in, n);
    in += n;
    left -= n;
    eng.CommitInput(n);
    return true;
  };

  bool established = false;
  uint8_t rbuf[256];
  const uint8_t wdata[8] = {'h', 'e', 'l', 'i', 'o', 0, 1, 2};
  for (unsigned step = 0; step < 200; ++step) {
    Engine::OpResult r;
    if (!established) {
      r = eng.Handshake(client ? Engine::CLIENT : Engine::SERVER);
      if (r == 1) {
        established = true;
        flush();
        continue;
      }
    } else {
      r = eng.Read(rbuf, sizeof rbuf);
      if (r > 0) {
        std::ignore = eng.Write(Engine::Buffer{wdata, sizeof wdata});
        flush();
        continue;
      }
    }
    flush();
    if (r == Engine::NEED_READ_AND_MAYBE_WRITE) {
      if (!feed())
        break;
    } else if (r == Engine::NEED_WRITE) {
      continue;
    } else {
      break;  // EOF or error
    }
  }
  std::ignore = eng.Shutdown();
  flush();
  return 0;
}
