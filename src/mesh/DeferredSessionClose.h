#pragma once

#include "concurrency/Lock.h"
#include "concurrency/LockGuard.h"
#include <atomic>

/**
 * Hands a transport disconnect reported on another task (e.g. the nRF52 Bluefruit callback task) over to a serialized
 * close: close() only ever runs under the session lock, never concurrently with getFromRadio()/handleToRadio(), and a
 * pending close always runs before the next session operation, so the old session is closed before a reconnect is served.
 */
class DeferredSessionClose
{
  public:
    /// Any task. Never closes inline.
    void requestClose() { pendingClose = true; }

    bool hasPendingClose() const { return pendingClose; }

    /// Runs `fn` under the session lock, closing a pending session first.
    template <typename CloseFn, typename Fn> auto runSerialized(CloseFn &&closeFn, Fn &&fn) -> decltype(fn())
    {
        concurrency::LockGuard guard(&lock);
        if (pendingClose.exchange(false))
            closeFn();
        return fn();
    }

    /// Returns true if a pending close was performed.
    template <typename CloseFn> bool runPendingClose(CloseFn &&closeFn)
    {
        if (!pendingClose)
            return false;
        concurrency::LockGuard guard(&lock);
        if (!pendingClose.exchange(false))
            return false;
        closeFn();
        return true;
    }

  private:
    concurrency::Lock lock;
    std::atomic<bool> pendingClose{false};
};
