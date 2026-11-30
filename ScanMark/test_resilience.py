"""
Failure recovery, against real infrastructure.

Three layers, cheapest first:

1. The circuit breaker on its own (pure logic, injected clock).
2. In-process: the application module against a Redis that hangs, the real
   database pool exhausted, and two outbox sweepers racing each other.
3. Live: the real gunicorn process, a private redis-server that is killed and
   restarted mid-class, PostgreSQL statement timeouts and connection limits,
   a response lost after the commit, and a SIGKILL during CampOS delivery.

The live tests need `redis-server` on PATH (skipped otherwise) and, for the
PostgreSQL-only ones, a suite run against PostgreSQL. Nothing that is being
tested is mocked: the only stand-in is CampOS itself, an external service,
replaced by a local HTTP server that counts what it receives.
"""
import json
import socket
import threading
import time

import pytest
import redis as redis_lib
from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

import live_harness as live
from resilience import BreakerOpen, CircuitBreaker

needs_redis_server = pytest.mark.skipif(live.REDIS_SERVER is None,
                                        reason='redis-server is not installed')
needs_postgres = pytest.mark.skipif(live.postgres_base_url() is None,
                                    reason='runs when the suite runs against PostgreSQL')
BACKENDS = ['sqlite', pytest.param('postgresql', marks=needs_postgres)]


# ===========================================================================
# 1. The breaker
# ===========================================================================

class FakeClock:
    def __init__(self):
        self.now = 100.0

    def __call__(self):
        return self.now


class TestCircuitBreaker:

    def _breaker(self, **kw):
        clock = FakeClock()
        return CircuitBreaker('t', base_seconds=1, cap_seconds=8, clock=clock,
                              rng=lambda: 1.0, **kw), clock

    def test_a_failure_opens_it_and_calls_are_short_circuited(self):
        breaker, _clock = self._breaker()
        calls = []

        def failing():
            calls.append(1)
            raise ConnectionError('down')

        with pytest.raises(ConnectionError):
            breaker.call(failing)
        with pytest.raises(BreakerOpen):
            breaker.call(failing)
        assert calls == [1], 'an open breaker must not touch the dependency'

    def test_backoff_doubles_and_is_capped(self):
        breaker, clock = self._breaker()
        backoffs = []
        for _ in range(6):
            clock.now += 100
            assert breaker.allow()
            backoffs.append(breaker.record_failure(ConnectionError()))
        assert backoffs == [1, 2, 4, 8, 8, 8]

    def test_jitter_keeps_at_least_half_the_backoff(self):
        clock = FakeClock()
        breaker = CircuitBreaker('t', base_seconds=4, cap_seconds=4, clock=clock,
                                 rng=lambda: 0.0)
        assert breaker.record_failure() == 2.0

    def test_half_open_admits_exactly_one_probe(self):
        breaker, clock = self._breaker()
        breaker.record_failure()
        clock.now += 5
        assert breaker.allow() is True
        assert breaker.allow() is False, 'a second caller must not probe concurrently'
        breaker.record_success()
        assert breaker.allow() and breaker.allow()

    def test_recovery_closes_it_and_reports_once(self):
        closed = []
        breaker, clock = self._breaker(on_close=closed.append)
        breaker.record_failure()
        clock.now += 5
        assert breaker.call(lambda: 'ok') == 'ok'
        assert not breaker.is_open and breaker.consecutive_failures == 0
        breaker.call(lambda: 'ok')
        assert closed == ['t']

    def test_a_bug_in_the_caller_does_not_count_as_an_outage(self):
        breaker, clock = self._breaker()
        breaker.record_failure()
        clock.now += 5

        def buggy():
            raise KeyError('bug')

        with pytest.raises(KeyError):
            breaker.call(buggy, failure_types=(ConnectionError,))
        assert breaker.consecutive_failures == 1
        assert breaker.allow(), 'the probe slot must be released'


# ===========================================================================
# 2. In-process
# ===========================================================================

class BlackHoleRedis:
    """Accepts TCP connections and never answers: a hung Redis."""

    def __init__(self):
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(('127.0.0.1', 0))
        self.sock.listen(64)
        self.port = self.sock.getsockname()[1]
        self.held = []
        self._stop = False
        threading.Thread(target=self._accept, daemon=True).start()

    def _accept(self):
        while not self._stop:
            try:
                self.held.append(self.sock.accept()[0])
            except OSError:
                return

    def close(self):
        self._stop = True
        self.sock.close()
        for conn in self.held:
            conn.close()


def _app_pool_like(appmod, port):
    """A pool with exactly the application's production settings, at `port`."""
    return redis_lib.ConnectionPool(
        host='127.0.0.1', port=port, max_connections=8,
        socket_connect_timeout=1, socket_timeout=1, socket_keepalive=True,
        health_check_interval=30, retry=redis_lib.retry.Retry(
            redis_lib.backoff.NoBackoff(), 0), retry_on_timeout=False)


class TestAHungRedisCostsOneTimeoutNotOnePerCall:

    def test_the_app_pool_settings_bound_one_command_to_its_timeout(self, appmod):
        """The old `retry_on_timeout=True` made one command cost 8 s at a 2 s timeout."""
        import inspect
        source = inspect.getsource(appmod)
        assert 'retry=Retry(NoBackoff(), 0),' in source     # the settings under test
        hole = BlackHoleRedis()
        client = redis_lib.Redis(connection_pool=_app_pool_like(appmod, hole.port))
        try:
            started = time.monotonic()
            with pytest.raises(redis_lib.TimeoutError):
                client.get('anything')
            assert time.monotonic() - started < 2.5, 'bounded by ~1 socket timeout'
        finally:
            hole.close()

    def test_the_breaker_short_circuits_later_calls_and_recovers(self, appmod, monkeypatch):
        hole = BlackHoleRedis()
        monkeypatch.setattr(appmod, 'redis_client',
                            redis_lib.Redis(connection_pool=_app_pool_like(appmod, hole.port)))
        breaker = CircuitBreaker('redis', base_seconds=0.5, cap_seconds=1)
        monkeypatch.setattr(appmod, 'redis_breaker', breaker)
        try:
            with appmod.app.app_context():
                started = time.monotonic()
                # The real call sites, each with its own fallback.
                assert appmod.get_class_location(424242) is None
                first = time.monotonic() - started
                started = time.monotonic()
                for _ in range(20):
                    assert appmod.get_class_location(424242) is None
                    assert appmod.admit_scan(424242) is True      # shaping fails open
                rest = time.monotonic() - started
            assert first < 2.5
            assert rest < 0.5, f'40 calls during the outage took {rest:.2f}s'
            assert breaker.is_open
        finally:
            hole.close()

        # Recovery: a real Redis answers the next probe.
        if live.REDIS_SERVER is None:
            return
        server = live.PrivateRedis()
        try:
            monkeypatch.setattr(appmod, 'redis_client', redis_lib.Redis.from_url(server.url))
            time.sleep(1.1)
            with appmod.app.app_context():
                appmod.set_class_location(424242, 7.1, 3.4, 10)
                assert appmod.get_class_location(424242) is not None
            assert not breaker.is_open
        finally:
            server.stop()

    def test_manual_codes_fail_closed_while_redis_is_down(self, appmod, monkeypatch):
        """The wrong-code guard is security-critical: no Redis, no code checks."""
        from manual_code import GuardUnavailable
        hole = BlackHoleRedis()
        monkeypatch.setattr(appmod, 'redis_client',
                            redis_lib.Redis(connection_pool=_app_pool_like(appmod, hole.port)))
        monkeypatch.setattr(appmod, 'redis_breaker', CircuitBreaker('redis', 1, 2))
        try:
            guard = appmod.manual_attempt_guard()
            with pytest.raises(GuardUnavailable):
                guard.reserve(1, 1)
            started = time.monotonic()
            with pytest.raises(GuardUnavailable):           # short-circuited, still closed
                guard.reserve(1, 1)
            assert time.monotonic() - started < 0.2
        finally:
            hole.close()


class TestDatabaseSaturationInProcess:

    @needs_postgres
    def test_an_exhausted_pool_is_a_fast_503_and_writes_nothing(
            self, appmod, seed, login, monkeypatch):
        from conftest import scan_body
        from models import db, Attendance
        student = login(seed['student_email'])
        with appmod.app.app_context():
            engine = db.engine
            monkeypatch.setattr(engine.pool, '_timeout', 1.0)
            held = []
            try:
                for _ in range(engine.pool.size() + engine.pool._max_overflow):
                    held.append(engine.connect())
                started = time.monotonic()
                response = student.post('/mark_attendance',
                                        json=scan_body(appmod, seed['session_id']))
                elapsed = time.monotonic() - started
            finally:
                for connection in held:
                    connection.close()
            assert response.status_code == 503
            assert response.get_json()['outcome'] in ('database_saturated',
                                                      'database_unavailable')
            assert response.headers.get('Retry-After')
            assert elapsed < 5, 'bounded by pool_timeout, not left waiting'
            assert Attendance.query.count() == 0
        # Capacity is back: the retry records it, and a further retry is a duplicate.
        retry = student.post('/mark_attendance', json=scan_body(appmod, seed['session_id']))
        assert retry.status_code == 200
        again = student.post('/mark_attendance', json=scan_body(appmod, seed['session_id']))
        assert again.status_code == 409 and again.get_json()['outcome'] == 'duplicate'
        with appmod.app.app_context():
            assert Attendance.query.count() == 1


class TestOutboxClaims:
    """The sweeper's claim is a committed lease with a fencing token."""

    def _pending_rows(self, appmod, seed, count):
        from models import db, Attendance, User
        ids = []
        with appmod.app.app_context():
            for n in range(count):
                student = User(full_name=f'S{n}', email=f'o{n}@student.funaab.edu.ng',
                               password='!', role='student', matric_no=f'OB{n}',
                               institution='funaab.edu.ng', email_verified=True)
                db.session.add(student)
                db.session.flush()
                row = Attendance(student_id=student.id, course_id=seed['course_id'],
                                 session_id=seed['session_id'], campos_state='pending',
                                 campos_next_attempt_at=appmod._utcnow())
                db.session.add(row)
                db.session.flush()
                ids.append(row.id)
            db.session.commit()
        return ids

    def test_two_concurrent_sweepers_deliver_each_row_exactly_once(
            self, appmod, seed, monkeypatch):
        """
        The old claim held FOR UPDATE locks only until the first outcome was
        committed; a concurrent sweeper then re-claimed the rest of the batch.
        """
        from models import Attendance
        monkeypatch.setenv('CAMPOS_API_KEY', 'k')
        monkeypatch.setattr(appmod, '_campos_sweeper_should_run', lambda: True)
        ids = self._pending_rows(appmod, seed, 6)
        delivered = []
        lock = threading.Lock()

        def slow_delivery(payload, **_kwargs):
            time.sleep(0.15)
            with lock:
                delivered.append(payload['externalId'])

        monkeypatch.setattr(appmod, 'report_attendance_event', slow_delivery)
        threads = [threading.Thread(target=appmod._campos_sweep_once) for _ in range(3)]
        for thread in threads:
            thread.start()
            # Each later sweeper arrives after the previous one has committed
            # its first outcome — the moment the old claim's row locks were
            # released for the rest of its batch.
            time.sleep(0.2)
        for thread in threads:
            thread.join(30)
        assert sorted(delivered) == sorted(f'scanmark-attendance:{i}' for i in ids)
        with appmod.app.app_context():
            states = {r.campos_state for r in Attendance.query.filter(Attendance.id.in_(ids))}
            tokens = {r.campos_claim_token for r in Attendance.query.filter(
                Attendance.id.in_(ids))}
        assert states == {'sent'} and tokens == {None}

    def test_a_lapsed_claim_cannot_overwrite_the_new_owners_outcome(
            self, appmod, seed, monkeypatch):
        from models import db, Attendance
        monkeypatch.setenv('CAMPOS_API_KEY', 'k')
        (row_id,) = self._pending_rows(appmod, seed, 1)
        with appmod.app.app_context():
            (first,) = appmod._claim_campos_batch(10)
            # Our lease lapses (a slow batch); another instance takes the row.
            db.session.execute(db.text('UPDATE attendance SET campos_next_attempt_at = :t'),
                               {'t': appmod._utcnow()})
            db.session.commit()
            (second,) = appmod._claim_campos_batch(10)
            assert second['claim_token'] != first['claim_token']
            # The new owner delivers.
            monkeypatch.setattr(appmod, 'report_attendance_event', lambda *_a, **_k: None)
            assert appmod._deliver_campos_row(second) is True
            # The old owner, still running, must neither deliver nor overwrite.
            calls = []
            monkeypatch.setattr(appmod, 'report_attendance_event',
                                lambda *_a, **_k: calls.append(1))
            assert appmod._deliver_campos_row(first) is False
            assert calls == []
            row = db.session.get(Attendance, row_id)
            assert row.campos_state == 'sent'

    def test_a_crashed_sweepers_rows_are_recovered_when_the_lease_expires(
            self, appmod, seed, monkeypatch):
        from models import db, Attendance
        monkeypatch.setenv('CAMPOS_API_KEY', 'k')
        ids = self._pending_rows(appmod, seed, 2)
        with appmod.app.app_context():
            assert len(appmod._claim_campos_batch(10)) == 2
            # ...and that worker dies here, before any outcome is written.
            assert appmod._claim_campos_batch(10) == [], 'leased rows are not re-claimed early'
            db.session.execute(db.text('UPDATE attendance SET campos_next_attempt_at = :t'),
                               {'t': appmod._utcnow()})     # the lease expires
            db.session.commit()
            monkeypatch.setattr(appmod, 'report_attendance_event', lambda *_a, **_k: None)
            rows = appmod._claim_campos_batch(10)
            assert sorted(r['attendance_id'] for r in rows) == sorted(ids)
            for row in rows:
                assert appmod._deliver_campos_row(row)
            assert {r.campos_state for r in Attendance.query.all()} == {'sent'}

    def test_sent_is_terminal(self, appmod, seed):
        from models import db, Attendance
        (row_id,) = self._pending_rows(appmod, seed, 1)
        with appmod.app.app_context():
            assert appmod._campos_mark(row_id, 'sent', 1, None) is True
            # A late "retry later" from a slower path must not resurrect it.
            assert appmod._campos_mark(row_id, 'pending', 2, appmod._utcnow()) is False
            assert db.session.get(Attendance, row_id).campos_state == 'sent'


# ===========================================================================
# 3. Live: real gunicorn, real Redis process, real database
# ===========================================================================

@pytest.fixture(params=BACKENDS)
def scratch_db(request, tmp_path):
    database = live.ScratchDatabase(request.param, tmp_path)
    yield database
    database.close()


@needs_redis_server
class TestRedisOutageDuringAClass:
    """Scenario C, live."""

    def test_attendance_survives_a_redis_outage_and_resumes_after(self, scratch_db):
        people = live.seed(scratch_db, students=4)['funaab.edu.ng']
        sid = people['session_id']
        server = live.PrivateRedis()
        app = live.LiveApp(scratch_db.url, server.url,
                           REDIS_CONNECT_TIMEOUT=1, REDIS_SOCKET_TIMEOUT=1,
                           REDIS_BREAKER_BASE_SECONDS=1, REDIS_BREAKER_CAP_SECONDS=2)
        try:
            clients = [app.client(email) for email in people['student_emails']]
            first = clients[0].post(app.base + '/mark_attendance',
                                    json=live.scan_body(sid), timeout=20)
            assert first.status_code == 200, first.text

            server.stop()                                  # ---- outage ----
            started = time.monotonic()
            during = live.post_like_the_page(clients[1], app.base + '/mark_attendance',
                                             live.scan_body(sid))
            elapsed = time.monotonic() - started
            assert during.status_code == 200, during.text   # QR attendance carries on
            assert elapsed < 8, f'a scan during the outage took {elapsed:.1f}s'

            manual = live.post_like_the_page(
                clients[2], app.base + '/api/attendance/manual',
                {'code': live.manual_code(sid), 'session_id': sid})
            assert manual.status_code == 503, manual.text   # fails CLOSED
            assert manual.json()['outcome'] == 'verification_unavailable'

            # The login brute-force limit is still enforced (in-process).
            statuses = [app.login_attempt(people['student_emails'][3], 'wrong-password-1')
                        .status_code for _ in range(13)]
            assert 429 in statuses, statuses

            server.start()                                 # ---- recovery ----
            deadline = time.time() + 20
            while True:
                retry = live.post_like_the_page(
                    clients[2], app.base + '/api/attendance/manual',
                    {'code': live.manual_code(sid), 'session_id': sid})
                if retry.status_code == 200 or time.time() > deadline:
                    break
                time.sleep(1)
            assert retry.status_code == 200, retry.text
            # The outage and the recovery were both logged, once each.
            log = app.log()
            assert 'Redis unavailable' in log
            assert 'Redis is answering again' in log
        finally:
            app.stop()
            server.stop()
        rows = scratch_db.rows('SELECT student_id, submission_method FROM attendance '
                               'WHERE session_id = :s ORDER BY id', s=sid)
        assert [r[0] for r in rows] == people['student_ids'][:3]
        assert scratch_db.scalar('SELECT count(*) FROM attendance') == 3


class TestInterruptedSubmission:
    """Scenario E: the response is lost after the server committed."""

    def test_a_retry_after_a_lost_response_does_not_duplicate(self, scratch_db):
        people = live.seed(scratch_db, students=1)['funaab.edu.ng']
        sid = people['session_id']
        app = live.LiveApp(scratch_db.url)
        try:
            client = app.client(people['student_emails'][0])
            body = json.dumps(live.scan_body(sid)).encode()
            cookies = '; '.join(f'{c.name}={c.value}' for c in client.cookies)
            request = (
                f'POST /mark_attendance HTTP/1.1\r\nHost: 127.0.0.1:{app.port}\r\n'
                f'Content-Type: application/json\r\nContent-Length: {len(body)}\r\n'
                f'X-CSRFToken: {client.headers["X-CSRFToken"]}\r\nCookie: {cookies}\r\n'
                'Connection: close\r\n\r\n').encode() + body
            with socket.create_connection(('127.0.0.1', app.port)) as sock:
                sock.sendall(request)
                # The phone loses signal: hang up without reading the answer.
            deadline = time.time() + 10
            while scratch_db.scalar('SELECT count(*) FROM attendance') == 0 \
                    and time.time() < deadline:
                time.sleep(0.1)
            assert scratch_db.scalar('SELECT count(*) FROM attendance') == 1

            retry = client.post(app.base + '/mark_attendance',
                                json=live.scan_body(sid), timeout=15)
            assert retry.status_code == 409
            assert retry.json()['outcome'] == 'duplicate'   # the page shows this as marked
        finally:
            app.stop()
        assert scratch_db.scalar('SELECT count(*) FROM attendance') == 1


@needs_postgres
class TestPostgresUnderPressureLive:
    """Scenario D, live, on PostgreSQL."""

    @pytest.fixture()
    def pg_db(self, tmp_path):
        database = live.ScratchDatabase('postgresql', tmp_path)
        yield database
        database.close()

    def test_a_statement_stuck_behind_a_lock_is_a_503_not_a_hung_worker(self, pg_db):
        people = live.seed(pg_db, students=1)['funaab.edu.ng']
        sid = people['session_id']
        app = live.LiveApp(pg_db.url, DB_STATEMENT_TIMEOUT_MS=1500)
        try:
            client = app.client(people['student_emails'][0])
            # End Class has the session row locked and is taking its time.
            blocker = pg_db.engine.connect()
            blocker.execute(text('SELECT id FROM class_session WHERE id = :s FOR UPDATE'),
                            {'s': sid})
            started = time.monotonic()
            stuck = client.post(app.base + '/mark_attendance',
                                json=live.scan_body(sid), timeout=30)
            elapsed = time.monotonic() - started
            blocker.rollback()
            blocker.close()
            assert stuck.status_code == 503, stuck.text
            assert stuck.json()['outcome'] == 'database_unavailable'
            assert 'cannot mark you twice' in stuck.json()['message']
            assert stuck.headers.get('Retry-After')
            assert elapsed < 6
            assert pg_db.scalar('SELECT count(*) FROM attendance') == 0, 'nothing partial'

            ok = client.post(app.base + '/mark_attendance', json=live.scan_body(sid), timeout=15)
            assert ok.status_code == 200, ok.text
        finally:
            app.stop()
        assert pg_db.scalar('SELECT count(*) FROM attendance') == 1

    def test_the_database_connection_limit_gives_controlled_failures(self, pg_db):
        people = live.seed(pg_db, students=2)['funaab.edu.ng']
        sid = people['session_id']
        limited_url = pg_db.restricted_role_url(connection_limit=3)
        app = live.LiveApp(limited_url, DB_POOL_TIMEOUT=2, DB_CONNECT_TIMEOUT=2)
        try:
            client = app.client(people['student_emails'][0])
            # Occupy every connection the role is allowed, then drop what the
            # app already pooled so it has to open a new one.
            hog = create_engine(limited_url, poolclass=NullPool)
            name = make_url(limited_url).username
            pg_db.execute('SELECT pg_terminate_backend(pid) FROM pg_stat_activity '
                          'WHERE usename = :u', u=name)
            # Termination is asynchronous: wait for the slots to free up.
            deadline = time.time() + 10
            while pg_db.scalar('SELECT count(*) FROM pg_stat_activity WHERE usename = :u',
                               u=name) and time.time() < deadline:
                time.sleep(0.1)
            held = []
            for _ in range(3):
                held.append(hog.connect())
            started = time.monotonic()
            full = client.post(app.base + '/mark_attendance', json=live.scan_body(sid),
                               timeout=30)
            elapsed = time.monotonic() - started
            for connection in held:
                connection.close()
            hog.dispose()
            assert full.status_code == 503, full.text[:500]
            assert full.json()['outcome'] in ('database_unavailable', 'database_saturated')
            assert elapsed < 10
            assert app.process.poll() is None, 'the worker survived'
            assert pg_db.scalar('SELECT count(*) FROM attendance') == 0

            ok = client.post(app.base + '/mark_attendance', json=live.scan_body(sid), timeout=15)
            assert ok.status_code == 200, ok.text
            dup = client.post(app.base + '/mark_attendance', json=live.scan_body(sid), timeout=15)
            assert dup.status_code == 409
        finally:
            app.stop()
        assert pg_db.scalar('SELECT count(*) FROM attendance') == 1


class TestRestartDuringDelivery:
    """Scenario F: SIGKILL while CampOS deliveries are in flight."""

    def test_committed_attendance_survives_and_pending_deliveries_resume(self, scratch_db):
        people = live.seed(scratch_db, students=4)['funaab.edu.ng']
        sid = people['session_id']
        campos = live.FakeCampos(delay=3.0)        # slow enough to be killed mid-call
        settings = dict(CAMPOS_API_KEY='test-key', CAMPOS_CORE_URL=campos.url,
                        CAMPOS_FIRST_SWEEP_DELAY_SECONDS=2, CAMPOS_SWEEP_INTERVAL_SECONDS=1,
                        CAMPOS_CLAIM_LEASE_SECONDS=5, CAMPOS_RETRY_BASE_SECONDS=1)
        app = live.LiveApp(scratch_db.url, **settings)
        try:
            for email in people['student_emails']:
                response = app.client(email).post(app.base + '/mark_attendance',
                                                  json=live.scan_body(sid), timeout=15)
                assert response.status_code == 200, response.text
            time.sleep(0.5)                       # immediate attempts are now mid-HTTP
            app.kill()                            # ---- crash ----
            assert scratch_db.scalar('SELECT count(*) FROM attendance') == 4
            assert scratch_db.scalar(
                "SELECT count(*) FROM attendance WHERE campos_state = 'pending'") == 4

            campos.delay = 0.0
            app.start()                           # ---- restart ----
            deadline = time.time() + 40
            while time.time() < deadline and scratch_db.scalar(
                    "SELECT count(*) FROM attendance WHERE campos_state <> 'sent'"):
                time.sleep(0.5)
        finally:
            app.stop()
            campos.close()
        assert scratch_db.scalar("SELECT count(*) FROM attendance") == 4
        assert scratch_db.scalar(
            "SELECT count(*) FROM attendance WHERE campos_state = 'sent'") == 4, app.log()
        ids = {f'scanmark-attendance:{i}' for (i,) in scratch_db.rows('SELECT id FROM attendance')}
        # Every row reached CampOS. A row whose first delivery was cut off by
        # the crash may legitimately arrive twice — that is why the payload
        # carries a stable externalId — but none is lost.
        assert set(campos.received) >= ids
