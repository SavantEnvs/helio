// Fuzzes helio's epoll socket (util/fibers/epoll_socket.cc + LinuxSocketBase in fiber_socket_base.cc):
// a byte-driven sequence of Recv / WriteSome / Shutdown(how) / Close on one end of a socketpair while
// the peer writes and closes. This is the area of upstream fix 8f9b31fec3 (graceful Shutdown when the
// descriptor is not usable). Ops that would park the fiber forever (Recv with no data and a live peer)
// are not issued: the generator keeps its own model of the peer. Shutdown/Recv after Close() is not
// issued either, as helio DCHECKs that contract (fd_ >= 0) on purpose.
#include <sys/uio.h>

#include <cstdint>
#include <cstring>

#include "mayhem/fiber_env.h"

using namespace util;
using namespace util::fb2;

extern "C" int LLVMFuzzerInitialize(int*, char***) {
  mayhem::StartProactor();
  return 0;
}

namespace {

void Run(ProactorBase* p, const uint8_t* data, size_t size) {
  mayhem::SocketPair sp(p);
  EpollSocket* sock = sp.a.get();
  size_t pos = 0;
  auto next = [&]() -> uint8_t { return pos < size ? data[pos++] : 0; };

  bool peer_open = true, closed = false;
  size_t pending = 0, sent = 0;  // bytes the peer wrote that we haven't read; bytes we wrote

  for (unsigned ops = 0; pos < size && ops < 64 && !closed; ++ops) {
    switch (next() % 6) {
      case 0: {  // peer sends up to 16 bytes
        if (!peer_open)
          break;
        uint8_t n = 1 + next() % 16;
        uint8_t buf[16];
        for (unsigned i = 0; i < n; ++i)
          buf[i] = next();
        ssize_t w = ::send(sp.b->native_handle(), buf, n, MSG_NOSIGNAL);
        if (w > 0)
          pending += w;
        break;
      }
      case 1:  // peer closes
        if (peer_open) {
          std::ignore = sp.b->Close();
          peer_open = false;
        }
        break;
      case 2: {  // Recv
        size_t len = 1 + next() % 32;
        if (pending == 0 && peer_open && sock->IsOpen())
          break;  // would park forever
        uint8_t buf[32];
        auto res = sock->Recv(io::MutableBytes{buf, len}, 0);
        if (res)
          pending -= std::min(pending, *res);
        else
          pending = 0;
        break;
      }
      case 3: {  // WriteSome (the peer never reads: stay far below the socket buffer)
        uint8_t buf[16];
        size_t n = 1 + next() % 16;
        for (size_t i = 0; i < n; ++i)
          buf[i] = next();
        if (sent > 4096)
          break;
        iovec v{buf, n};
        auto res = sock->WriteSome(&v, 1);
        if (res)
          sent += *res;
        break;
      }
      case 4: {  // Shutdown
        int how = next() % 3;  // SHUT_RD, SHUT_WR, SHUT_RDWR
        std::ignore = sock->Shutdown(how);
        break;
      }
      case 5:
        std::ignore = sock->Close();
        closed = true;
        break;
    }
  }
  if (!closed)
    std::ignore = sock->Close();
  if (peer_open)
    std::ignore = sp.b->Close();
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0)
    return -1;
  ProactorBase* p = mayhem::StartProactor();
  p->Await([&] { Run(p, data, size); });
  return 0;
}
