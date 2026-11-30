"""
Real-process harness for the failure-recovery and end-to-end scenario tests.

Nothing here is a mock of the thing under test:

* the application runs as the real Procfile command (gunicorn + gthread),
  booted only after `migrate.py upgrade` — the deployment sequence;
* Redis is a private `redis-server` process the test can kill and restart
  on the same port, which is what an outage and a recovery actually are;
* the database is a throwaway SQLite file or a scratch PostgreSQL database
  (when the suite runs against PostgreSQL), migrated to head;
* CampOS is a small local HTTP server that records every delivery it
  receives, so "delivered exactly once" is counted at the receiving end.

Test helpers only; not imported by the application.
"""
from __future__ import annotations

import hashlib
import hmac
import http.server
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
import uuid

from sqlalchemy import create_engine, text
from sqlalchemy.engine import make_url

import schema_version

HERE = os.path.dirname(os.path.abspath(__file__))
SECRET = 'live-harness-secret-key'
PASSWORD = 'correct-horse-9'
REDIS_SERVER = shutil.which('redis-server')


def free_port():
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def postgres_base_url():
    url = schema_version.database_url(os.environ.get('DATABASE_URL', ''))
    return url if url.startswith('postgresql') else None


# ---------------------------------------------------------------------------
# Databases
# ---------------------------------------------------------------------------

class ScratchDatabase:
    """A brand-new database, migrated to head; dropped on close()."""

    def __init__(self, kind, tmp_path, before_migrate=()):
        """`before_migrate`: SQL run on the empty database first (a legacy schema)."""
        self.kind = kind
        self._admin = None
        if kind == 'sqlite':
            self.url = f'sqlite:///{tmp_path}/live-{uuid.uuid4().hex[:6]}.db'
        else:
            base = make_url(postgres_base_url())
            self.name = f'scanmark_live_{uuid.uuid4().hex[:10]}'
            self._admin = create_engine(base.set(database='postgres'),
                                        isolation_level='AUTOCOMMIT')
            with self._admin.connect() as connection:
                connection.execute(text(f'CREATE DATABASE {self.name}'))
            self.url = base.set(database=self.name).render_as_string(hide_password=False)
        self.engine = create_engine(self.url)
        if before_migrate:
            with self.engine.begin() as connection:
                for statement in before_migrate:
                    connection.execute(text(statement))
        schema_version.upgrade(self.url)

    def scalar(self, sql, **params):
        with self.engine.connect() as connection:
            return connection.execute(text(sql), params).scalar()

    def rows(self, sql, **params):
        with self.engine.connect() as connection:
            return [tuple(r) for r in connection.execute(text(sql), params)]

    def execute(self, sql, **params):
        with self.engine.begin() as connection:
            return connection.execute(text(sql), params)

    def close(self):
        self.engine.dispose()
        if self._admin is not None:
            with self._admin.connect() as connection:
                connection.execute(text(
                    'SELECT pg_terminate_backend(pid) FROM pg_stat_activity '
                    'WHERE datname = :n AND pid <> pg_backend_pid()'), {'n': self.name})
                connection.execute(text(f'DROP DATABASE IF EXISTS {self.name}'))
                for role in getattr(self, '_roles', ()):
                    connection.execute(text(f'DROP ROLE IF EXISTS {role}'))
            self._admin.dispose()

    def restricted_role_url(self, connection_limit):
        """
        A non-superuser login with a hard CONNECTION LIMIT, owning nothing but
        allowed to use this database: PostgreSQL's per-role limit is the real
        "max connections reached" condition (superusers are exempt from it).
        """
        assert self.kind == 'postgresql'
        role = f'sm_app_{uuid.uuid4().hex[:8]}'
        self._roles = [*getattr(self, '_roles', ()), role]
        with self._admin.connect() as connection:
            connection.execute(text(
                f"CREATE ROLE {role} LOGIN PASSWORD 'pw' CONNECTION LIMIT {connection_limit}"))
        self.execute(f'GRANT ALL ON ALL TABLES IN SCHEMA public TO {role}')
        self.execute(f'GRANT ALL ON ALL SEQUENCES IN SCHEMA public TO {role}')
        url = make_url(self.url).set(username=role, password='pw')
        return url.render_as_string(hide_password=False)


def seed(db, institutions=('funaab.edu.ng',), students=3, code='CSC201'):
    """One coordinator, `students` enrolled students, one open session, per institution."""
    from werkzeug.security import generate_password_hash
    hashed = generate_password_hash(PASSWORD, method='scrypt')
    out = {}
    for index, institution in enumerate(institutions):
        short = institution.split('.')[0]
        with db.engine.begin() as connection:
            def insert_user(email, role, matric=None, department='Computer Science',
                            faculty='Physical Sciences'):
                return connection.execute(text(
                    'INSERT INTO "user" (full_name, email, password, role, institution, '
                    'matric_no, level, department, faculty, email_verified) '
                    'VALUES (:n, :e, :p, :r, :i, :m, :l, :d, :f, TRUE) RETURNING id'),
                    {'n': email.split('@')[0].title(), 'e': email, 'p': hashed, 'r': role,
                     'i': institution, 'm': matric, 'l': '300' if matric else None,
                     'd': department, 'f': faculty}).scalar()

            coordinator = insert_user(f'coord.{short}@staff.{institution}', 'Course Coordinator')
            student_ids = [insert_user(f's{n}.{short}@student.{institution}', 'student',
                                       matric=f'{short.upper()}{index}{n:04d}')
                           for n in range(students)]
            course = connection.execute(text(
                'INSERT INTO course (code, title, academic_year, semester, section, archived, '
                'institution, department, faculty, coordinator_id) VALUES '
                "(:code, :t, '2026/2027', 'First', '', FALSE, :i, 'Computer Science', "
                "'Physical Sciences', :c) RETURNING id"),
                {'code': code, 't': f'Data Structures ({short})', 'i': institution,
                 'c': coordinator}).scalar()
            for sid in student_ids:
                connection.execute(text('INSERT INTO enrollments (user_id, course_id) '
                                        'VALUES (:u, :c)'), {'u': sid, 'c': course})
            session = connection.execute(text(
                'INSERT INTO class_session (course_id, title, date_created, active, kind, '
                "sequence) VALUES (:c, 'Week 1', CURRENT_TIMESTAMP, TRUE, 'Lecture', 1) "
                'RETURNING id'), {'c': course}).scalar()
            connection.execute(text(
                'INSERT INTO session_roster (session_id, student_id, course_id) '
                'SELECT :s, user_id, :c FROM enrollments WHERE course_id = :c'),
                {'s': session, 'c': course})
        out[institution] = {
            'coordinator_email': f'coord.{short}@staff.{institution}',
            'student_emails': [f's{n}.{short}@student.{institution}' for n in range(students)],
            'student_ids': student_ids, 'course_id': course, 'session_id': session,
        }
    return out


# ---------------------------------------------------------------------------
# Redis
# ---------------------------------------------------------------------------

class PrivateRedis:
    """A redis-server the test owns: stop() is an outage, start() a recovery."""

    def __init__(self):
        if REDIS_SERVER is None:
            raise RuntimeError('redis-server is not installed')
        self.port = free_port()
        self.process = None
        self.start()

    @property
    def url(self):
        return f'redis://127.0.0.1:{self.port}/0'

    def start(self):
        self.process = subprocess.Popen(
            [REDIS_SERVER, '--port', str(self.port), '--save', '', '--appendonly', 'no',
             '--bind', '127.0.0.1'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                with socket.create_connection(('127.0.0.1', self.port), timeout=0.2):
                    return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError('redis-server did not start')

    def stop(self):
        if self.process and self.process.poll() is None:
            self.process.kill()
            self.process.wait(10)

    close = stop


# ---------------------------------------------------------------------------
# A fake CampOS that counts what it receives
# ---------------------------------------------------------------------------

class FakeCampos:

    def __init__(self, delay=0.0):
        self.delay = delay
        self.received = []          # externalIds, in arrival order
        self.lock = threading.Lock()
        harness = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):      # noqa: N802
                length = int(self.headers.get('Content-Length') or 0)
                body = json.loads(self.rfile.read(length) or b'{}')
                time.sleep(harness.delay)
                with harness.lock:
                    harness.received.append(body.get('externalId'))
                self.send_response(201)
                self.send_header('Content-Type', 'application/json')
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(('127.0.0.1', free_port()), Handler)
        self.url = f'http://127.0.0.1:{self.server.server_address[1]}'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()


# ---------------------------------------------------------------------------
# The application, as gunicorn
# ---------------------------------------------------------------------------

class LiveApp:

    def __init__(self, database_url, redis_url=None, **env):
        self.port = free_port()
        self.base = f'http://127.0.0.1:{self.port}'
        self.env = {k: v for k, v in os.environ.items()
                    if k not in ('REDIS_URL', 'SCANMARK_TEST_REDIS_URL', 'FLASK_ENV')}
        self.env.update({
            'SCANMARK_ENV': 'development', 'SECRET_KEY': SECRET,
            'DATABASE_URL': database_url, 'MAIL_SERVER': '127.0.0.1', 'MAIL_PORT': '2525',
            'WEB_CONCURRENCY': '1', 'GUNICORN_THREADS': '4', 'GEOFENCE_REQUIRED': 'false',
            'GUNICORN_CMD_ARGS': f'-b 127.0.0.1:{self.port} --graceful-timeout 2',
            'REQUIRE_EMAIL_VERIFICATION': 'false',
        })
        if redis_url:
            self.env['REDIS_URL'] = redis_url
        self.env.update({k: str(v) for k, v in env.items()})
        self.log_path = os.path.join('/tmp', f'scanmark-live-{self.port}.log')
        self.process = None
        self.start()

    def start(self, timeout=60):
        self._log = open(self.log_path, 'ab')
        self.process = subprocess.Popen(
            [sys.executable, '-m', 'gunicorn', '--config', 'gunicorn.conf.py', 'app:app'],
            cwd=HERE, env=self.env, stdout=self._log, stderr=subprocess.STDOUT,
            start_new_session=True)
        import requests
        deadline = time.time() + timeout
        while time.time() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError('gunicorn exited during boot:\n' + self.log())
            try:
                if requests.get(self.base + '/livez', timeout=1).status_code < 500:
                    return
            except requests.RequestException:
                time.sleep(0.2)
        raise RuntimeError('gunicorn did not become ready:\n' + self.log())

    def kill(self):
        """SIGKILL the whole process group: a crash, not a graceful stop."""
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGKILL)
            self.process.wait(10)
        self._log.close()

    def stop(self):
        if self.process and self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGTERM)
            try:
                self.process.wait(15)
            except subprocess.TimeoutExpired:
                os.killpg(self.process.pid, signal.SIGKILL)
                self.process.wait(10)
        if not self._log.closed:
            self._log.close()

    close = stop

    def log(self):
        try:
            with open(self.log_path, encoding='utf-8', errors='replace') as handle:
                return handle.read()[-6000:]
        except OSError:
            return ''

    # -- clients -------------------------------------------------------------
    def client(self, email, password=PASSWORD):
        import requests
        session = requests.Session()
        page = session.get(self.base + '/login', timeout=10)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        response = session.post(self.base + '/login', timeout=15, allow_redirects=False,
                                data={'email': email, 'password': password, 'csrf_token': token})
        assert response.status_code in (302, 303), (response.status_code, response.text[:300])
        dashboard = session.get(self.base + '/dashboard', timeout=15)
        match = re.search(r'CSRF_TOKEN\s*=\s*"([^"]+)"', dashboard.text) or \
            re.search(r'name="csrf-token" content="([^"]+)"', dashboard.text)
        session.headers['X-CSRFToken'] = match.group(1) if match else token
        return session

    def login_attempt(self, email, password):
        import requests
        session = requests.Session()
        page = session.get(self.base + '/login', timeout=10)
        token = re.search(r'name="csrf_token" value="([^"]+)"', page.text).group(1)
        return session.post(self.base + '/login', timeout=15, allow_redirects=False,
                            data={'email': email, 'password': password, 'csrf_token': token})


def post_like_the_page(client, url, body, timeout=30):
    """
    POST JSON the way scanner.js / manual-code.js do: if the server answers
    `csrf_expired` with a fresh token (its session store lost the old one,
    e.g. a Redis outage falling back to cookie sessions), adopt the token and
    resend — at most twice, as the pages do.
    """
    response = client.post(url, json=body, timeout=timeout)
    for _ in range(2):
        try:
            payload = response.json()
        except ValueError:
            return response
        if payload.get('outcome') != 'csrf_expired' or not payload.get('csrf_token'):
            return response
        client.headers['X-CSRFToken'] = payload['csrf_token']
        response = client.post(url, json=body, timeout=timeout)
    return response


def qr_token(session_id, age_seconds=0, secret=SECRET):
    ts = int(time.time()) - age_seconds
    message = f'S{session_id}|{ts}'
    signature = hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()[:16]
    return f'{message}|{signature}'


def scan_body(session_id, **extra):
    body = {'qr_data': qr_token(session_id), 'captured_at': time.time() * 1000,
            'device_id': 'live-harness'}
    body.update(extra)
    return body


def manual_code(session_id, secret=SECRET):
    import manual_code as mc
    return mc.ManualCodeGenerator(mc.derive_key(secret)).window(session_id).code
