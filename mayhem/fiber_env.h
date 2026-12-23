// Shared by the socket / HTTP / TLS harnesses: one epoll proactor thread for the whole process,
// created once in LLVMFuzzerInitialize (read-only afterwards). Every input runs on it in a fresh
// fiber via Await() with its own socketpair, so nothing carries over between inputs.
#pragma once

#include <signal.h>
#include <sys/socket.h>

#include <memory>

#include "base/cycle_clock.h"
#include "util/fibers/epoll_socket.h"
#include "util/fibers/fibers.h"
#include "util/fibers/pool.h"

namespace mayhem {

inline util::fb2::ProactorBase* StartProactor() {
  static std::unique_ptr<util::ProactorPool> pool;
  if (!pool) {
    // MainInitGuard does this in a real helio program; the fiber scheduler divides by the TSC frequency.
    // (The rest of MainInitGuard installs signal handlers and a terminate hook that would hide crashes.)
    base::CycleClock::InitOnce();
    signal(SIGPIPE, SIG_IGN);  // writes to a closed peer must report EPIPE, not kill the process
    pool.reset(util::fb2::Pool::Epoll(1));
    pool->Run();
  }
  return pool->at(0);
}

// Wraps a non-blocking AF_UNIX stream pair; caller owns both sockets. Must run on the proactor.
struct SocketPair {
  std::unique_ptr<util::fb2::EpollSocket> a, b;
  SocketPair(util::fb2::ProactorBase* p) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK, 0, sv) != 0)
      abort();
    a.reset(new util::fb2::EpollSocket(sv[0]));
    b.reset(new util::fb2::EpollSocket(sv[1]));
    a->SetProactor(p);
    b->SetProactor(p);
  }
};

}  // namespace mayhem
