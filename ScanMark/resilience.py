"""
A small circuit breaker for optional dependencies (Redis, today).

Why it exists. Every Redis call in ScanMark already has a fallback — the
classroom pin is rebuilt from the database, the QR and headcount caches are
recomputed, admission shaping admits — but a fallback that is reached only
after a timeout is still an outage. Measured against a Redis that accepts
connections and never answers, each command cost 8 s (2 s socket timeout x a
retry x the health-check ping), and a scan makes several. Every scan in the
room then outlived its QR token.

The breaker makes the cost of an outage ONE bounded timeout per backoff
window per process, instead of one per call:

  closed     calls go through; a failure opens the breaker
  open       calls fail immediately (BreakerOpen) until the backoff expires
  half-open  exactly one caller probes; success closes, failure re-opens
             with a doubled (capped, jittered) backoff

Jitter keeps a fleet of workers from probing a recovering Redis in the same
instant. There is no background reconnect loop at all: recovery is driven by
real traffic, one probe at a time, so nothing spins while Redis is down and
nothing is duplicated when it comes back — a probe is just the next ordinary
call, which its caller would have made anyway.

Framework-free so it can be unit-tested without the application.
"""
from __future__ import annotations

import random
import threading
import time


class BreakerOpen(Exception):
    """Raised instead of calling a dependency the breaker considers down."""


class CircuitBreaker:

    def __init__(self, name, base_seconds=1.0, cap_seconds=30.0, clock=time.monotonic,
                 on_open=None, on_close=None, rng=random.random):
        self.name = name
        self.base_seconds = max(0.01, float(base_seconds))
        self.cap_seconds = max(self.base_seconds, float(cap_seconds))
        self._clock = clock
        self._rng = rng
        self._lock = threading.Lock()
        self._failures = 0            # consecutive failures
        self._open_until = 0.0
        self._probing = False
        self._on_open = on_open
        self._on_close = on_close

    # -- state ---------------------------------------------------------------
    @property
    def is_open(self):
        with self._lock:
            return self._failures > 0 and self._clock() < self._open_until

    @property
    def consecutive_failures(self):
        return self._failures

    def allow(self):
        """True if a call may go through now (claims the probe when half-open)."""
        with self._lock:
            if self._failures == 0:
                return True
            if self._clock() < self._open_until or self._probing:
                return False
            self._probing = True
            return True

    def record_success(self):
        with self._lock:
            was_failing = self._failures > 0
            self._failures = 0
            self._open_until = 0.0
            self._probing = False
        if was_failing and self._on_close:
            self._on_close(self.name)

    def record_failure(self, error=None):
        with self._lock:
            self._failures += 1
            self._probing = False
            backoff = min(self.cap_seconds,
                          self.base_seconds * (2 ** (self._failures - 1)))
            # "Equal jitter": at least half the backoff, so the breaker never
            # re-probes almost immediately, and never more than the cap.
            backoff = backoff / 2 + self._rng() * backoff / 2
            self._open_until = self._clock() + backoff
            first = self._failures == 1
        if self._on_open:
            self._on_open(self.name, error, backoff, first)
        return backoff

    def release_probe(self):
        """The call ended without evidence either way (e.g. a bug, not an outage)."""
        with self._lock:
            self._probing = False

    def call(self, function, *args, failure_types=(Exception,), **kwargs):
        if not self.allow():
            raise BreakerOpen(f'{self.name} is unavailable (circuit open)')
        try:
            result = function(*args, **kwargs)
        except failure_types as error:
            self.record_failure(error)
            raise
        except BaseException:
            # Not a dependency failure (a bug, an interrupt): release the
            # probe slot without judging the dependency either way.
            self.release_probe()
            raise
        self.record_success()
        return result
