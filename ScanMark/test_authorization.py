"""
Adversarial authorization and tenant-isolation tests.

The fixture is two universities on one instance whose department and faculty
NAMES collide (both have "Computer Science" in "Physical Sciences"), plus a
second department and faculty inside the first university, and one account
of every role. Each test then tries to cross a boundary the way an attacker
would: by changing an id in a URL, a field in a body, or calling an API the
page never shows them — and asserts the backend refuses AND that nothing was
read or changed. The positive cases (each role keeps exactly the access it
is meant to have) are tested alongside, because an authorization fix that
locks legitimate users out is a regression too.

Sweeps are generated from the live URL map, so a NEW route that takes a
course, session, classroom or event id is covered the day it is added.
"""
import pytest
from flask import url_for

from conftest import VALID_PASSWORD, scan_body

A, B = 'funaab.edu.ng', 'unilag.edu.ng'

#: Endpoints that are public by design (sign-in, recovery, health, the
#: walk-up event check-in whose token is its credential, static assets).
PUBLIC_ENDPOINTS = {
    'home', 'login', 'signup', 'forgot_password', 'reset_password', 'verify_email',
    'resend_verification', 'livez', 'healthz', 'internal_metrics', 'serve_sw',
    'campos_sso_start', 'campos_sso_callback', 'login_google', 'authorize_google',
    'event_checkin', 'event_checkin_submit', 'event_count', 'static',
}


def _hash():
    from werkzeug.security import generate_password_hash
    return generate_password_hash(VALID_PASSWORD, method='scrypt')


@pytest.fixture()
def world(appmod, seed, other_institution):
    """
    Institution A (seed): CS course CSC201 in Physical Sciences, coordinated by
    Ada, taught by invited lecturer Grace; plus a Mathematics course in
    Agricultural Sciences coordinated by Musa. Institution B
    (other_institution): its own CSC201 in a same-named department/faculty,
    with a classroom and a walk-up event. One supervisor of every kind on
    each side.
    """
    from models import (db, User, Course, ClassSession, Attendance, Classroom,
                        EventSession, course_instructors)
    hashed = _hash()

    def person(name, email, role, institution, **kw):
        user = User(full_name=name, email=email, password=hashed, role=role,
                    institution=institution, email_verified=True, **kw)
        db.session.add(user)
        db.session.flush()
        return user

    with appmod.app.app_context():
        musa = person('Musa Maths', 'musa@staff.funaab.edu.ng', 'Course Coordinator', A,
                      department='Mathematics', faculty='Agricultural Sciences')
        tayo = db.session.get(User, seed['other_student_id'])
        maths = Course(code='MTH101', title='Calculus', coordinator_id=musa.id,
                       department='Mathematics', faculty='Agricultural Sciences',
                       institution=A)
        db.session.add(maths)
        db.session.flush()
        tayo.enrolled_courses.append(maths)
        maths_session = ClassSession(course_id=maths.id, title='Maths Week 1')
        db.session.add(maths_session)
        db.session.flush()
        appmod._snapshot_roster(maths_session)
        db.session.add(Attendance(student_id=tayo.id, course_id=maths.id,
                                  session_id=maths_session.id))
        db.session.execute(course_instructors.insert().values(
            user_id=seed['lecturer_id'], course_id=seed['course_id']))

        actors = {
            'hod_cs': person('Hod Cs', 'hodcs@staff.funaab.edu.ng', 'hod', A,
                             department='Computer Science', faculty='Physical Sciences'),
            'hod_maths': person('Hod Maths', 'hodm@staff.funaab.edu.ng', 'hod', A,
                                department='Mathematics', faculty='Agricultural Sciences'),
            'dean_ps': person('Dean Ps', 'deanps@staff.funaab.edu.ng', 'dean', A,
                              faculty='Physical Sciences'),
            'dean_agric': person('Dean Ag', 'deanag@staff.funaab.edu.ng', 'dean', A,
                                 faculty='Agricultural Sciences'),
            'dap': person('Dap A', 'dap@staff.funaab.edu.ng', 'dap', A),
            'dap_b': person('Dap B', 'dap@staff.unilag.edu.ng', 'dap', B),
        }
        room_b = Classroom(institution=B, name='UNILAG LT1', latitude=6.5, longitude=3.4,
                           created_by_id=other_institution['coordinator_id'])
        event_b = EventSession(public_token='b' * 40, title='Unilag Orientation',
                               created_by_id=other_institution['coordinator_id'])
        db.session.add_all([room_b, event_b])
        db.session.commit()
        return {
            **seed,
            'maths_course_id': maths.id, 'maths_session_id': maths_session.id,
            'musa_email': musa.email,
            'emails': {key: user.email for key, user in actors.items()},
            'b': {**other_institution, 'classroom_id': room_b.id,
                  'event_token': event_b.public_token,
                  'fingerprints': other_institution['fingerprints']
                  + ('UNILAG LT1', 'Unilag Orientation')},
        }


def _b_state(appmod, world):
    """Everything about institution B an attack could change."""
    from models import (db, Course, ClassSession, Attendance, Classroom, EventSession,
                        AuditLog, course_instructors, enrollments)
    b = world['b']
    with appmod.app.app_context():
        db.session.expire_all()
        course = db.session.get(Course, b['course_id'])
        session_row = db.session.get(ClassSession, b['session_id'])
        room = db.session.get(Classroom, b['classroom_id'])
        event = EventSession.query.filter_by(public_token=b['event_token']).one()
        return {
            'course': (course.code, course.title, course.archived, course.academic_year),
            'session': (session_row.active, session_row.ended_at, session_row.classroom_id,
                        session_row.title),
            'sessions': ClassSession.query.filter_by(course_id=b['course_id']).count(),
            'attendance': Attendance.query.filter_by(course_id=b['course_id']).count(),
            'room': (room.name, room.radius_m, room.latitude),
            'event': (event.active, event.title),
            'instructors': db.session.execute(course_instructors.select().where(
                course_instructors.c.course_id == b['course_id'])).fetchall(),
            'enrolled': db.session.execute(enrollments.select().where(
                enrollments.c.course_id == b['course_id'])).fetchall(),
            'audit': AuditLog.query.filter_by(course_id=b['course_id']).count(),
        }


def _leaked(response, fingerprints):
    body = response.get_data(as_text=True)
    return [f for f in fingerprints if f in body]


def _object_routes(appmod):
    for rule in appmod.app.url_map.iter_rules():
        if rule.endpoint in PUBLIC_ENDPOINTS:
            continue
        if not rule.arguments & {'course_id', 'session_id', 'classroom_id', 'token'}:
            continue
        yield rule


def _path(appmod, rule, ids):
    with appmod.app.test_request_context():
        return url_for(rule.endpoint, **{arg: ids[arg] for arg in rule.arguments})


# ---------------------------------------------------------------------------
# 10. Unauthenticated callers
# ---------------------------------------------------------------------------

class TestUnauthenticated:

    def test_every_protected_route_and_method_refuses_an_anonymous_caller(
            self, appmod, world, client):
        ids = {'course_id': world['course_id'], 'session_id': world['session_id'],
               'classroom_id': 1, 'token': 'b' * 40, 'user_id': 1}
        fingerprints = ('Kemi Student', '20200001', 'Data Structures', 'Week 1')
        findings = []
        for rule in appmod.app.url_map.iter_rules():
            if rule.endpoint in PUBLIC_ENDPOINTS:
                continue
            path = _path(appmod, rule, ids)
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                response = client.open(path, method=method)
                ok = (response.status_code in (401, 403, 404, 405)
                      or (response.status_code == 302
                          and '/login' in response.headers.get('Location', '')))
                if not ok or _leaked(response, fingerprints):
                    findings.append(f'{method} {path} -> {response.status_code}')
        assert not findings, '\n'.join(findings)

    def test_metrics_are_not_public_in_production(self, appmod, client, monkeypatch):
        monkeypatch.setattr(appmod, 'is_production_environment', lambda *a, **k: True)
        monkeypatch.delenv('METRICS_TOKEN', raising=False)
        assert client.get('/internal/metrics').status_code == 404
        monkeypatch.setenv('METRICS_TOKEN', 'secret-token')
        assert client.get('/internal/metrics').status_code == 404
        assert client.get('/internal/metrics',
                          headers={'Authorization': 'Bearer wrong'}).status_code == 404
        assert client.get('/internal/metrics',
                          headers={'Authorization': 'Bearer secret-token'}).status_code == 200


# ---------------------------------------------------------------------------
# 1, 4, 8, 9, 12. Cross-institution, by every role, every method
# ---------------------------------------------------------------------------

A_ACTORS = ['student', 'lecturer', 'coordinator', 'hod_cs', 'dean_ps', 'dap']


def _email(world, actor):
    return {'student': world['student_email'], 'lecturer': world['lecturer_email'],
            'coordinator': world['coordinator_email']}.get(actor) or world['emails'][actor]


class TestCrossInstitution:

    @pytest.mark.parametrize('actor', A_ACTORS)
    def test_no_role_reads_or_changes_another_universitys_objects_by_id(
            self, appmod, world, login, actor):
        b = world['b']
        ids = {'course_id': b['course_id'], 'session_id': b['session_id'],
               'classroom_id': b['classroom_id'], 'token': b['event_token']}
        before = _b_state(appmod, world)
        client = login(_email(world, actor))
        findings = []
        for rule in _object_routes(appmod):
            path = _path(appmod, rule, ids)
            for method in sorted(rule.methods - {'HEAD', 'OPTIONS'}):
                data = {'radius_m': '500', 'classroom_id': str(b['classroom_id']),
                        'title': 'Hijacked', 'code': 'HIJ101', 'kind': 'Lecture',
                        'latitude': '1', 'longitude': '1', 'lat': '1', 'lon': '1'}
                response = client.open(path, method=method,
                                       data=data if method == 'POST' else None)
                if response.status_code >= 500:
                    findings.append(f'{method} {path} -> {response.status_code}')
                if response.status_code == 200 and method == 'GET':
                    findings.append(f'{method} {path} -> 200 for a foreign object')
                leaked = _leaked(response, b['fingerprints'])
                if leaked:
                    findings.append(f'{method} {path} leaked {leaked}')
        assert not findings, f'{actor}:\n' + '\n'.join(findings)
        assert _b_state(appmod, world) == before, f'{actor} changed institution B'

    @pytest.mark.parametrize('actor', ['hod_cs', 'dean_ps', 'dap'])
    def test_a_supervisor_cannot_read_a_same_named_department_elsewhere(
            self, appmod, world, login, actor):
        """The regression: name-only matching (and DAP=everything) leaked B."""
        client = login(_email(world, actor))
        b = world['b']
        for path in (f"/course/{b['course_id']}/download_csv",
                     f"/course/{b['course_id']}/attendance",
                     f"/session/{b['session_id']}/attendance",
                     f"/course/{b['course_id']}/analytics",
                     f"/course/{b['course_id']}/audit"):
            response = client.get(path)
            assert response.status_code in (302, 403, 404), (path, response.status_code)
            assert not _leaked(response, b['fingerprints']), path

    def test_a_student_cannot_scan_into_another_universitys_class(
            self, appmod, world, login):
        from models import Attendance
        kemi = login(world['student_email'])
        response = kemi.post('/mark_attendance',
                             json=scan_body(appmod, world['b']['session_id']))
        assert response.status_code == 403
        response = kemi.post('/api/attendance/manual', json={
            'code': appmod.manual_code_payload(world['b']['session_id'])['code'],
            'session_id': world['b']['session_id']})
        assert response.status_code in (403, 404)
        with appmod.app.app_context():
            assert Attendance.query.filter_by(student_id=world['student_id']).count() == 0

    def test_an_institution_named_in_the_body_is_ignored(self, appmod, world, login):
        """8: the server decides the tenant, never the form."""
        from models import Course, Classroom
        ada = login(world['coordinator_email'])
        ada.post('/add_course', data={'code': 'CSC777', 'title': 'Planted',
                                      'institution': B, 'department': 'Computer Science'})
        ada.post('/classrooms/add', data={'name': 'Planted Room', 'institution': B,
                                          'latitude': '7.2', 'longitude': '3.4'})
        with appmod.app.app_context():
            course = Course.query.filter_by(code='CSC777').one()
            assert course.institution == A
            room = Classroom.query.filter_by(name='Planted Room').one_or_none()
            assert room is None or room.institution == A

    def test_another_universitys_dap_sees_none_of_this_one(self, appmod, world, login):
        dap_b = login(world['emails']['dap_b'])
        for path in (f"/course/{world['course_id']}/download_csv",
                     f"/course/{world['maths_course_id']}/attendance"):
            response = dap_b.get(path)
            assert response.status_code in (302, 403, 404)
            assert b'Kemi Student' not in response.data
        dashboard = dap_b.get('/dap_dashboard', follow_redirects=True)
        assert b'Data Structures' not in dashboard.data and b'Calculus' not in dashboard.data


# ---------------------------------------------------------------------------
# 6, 7. Department and faculty scope inside one university
# ---------------------------------------------------------------------------

READS = ('/course/{c}/download_csv', '/course/{c}/attendance', '/course/{c}/analytics',
         '/course/{c}/audit', '/session/{s}/attendance')


def _reads(world, course_key, session_key):
    return [p.format(c=world[course_key], s=world[session_key]) for p in READS]


class TestSupervisoryScope:

    @pytest.mark.parametrize('actor,own,foreign', [
        ('hod_cs', ('course_id', 'session_id'), ('maths_course_id', 'maths_session_id')),
        ('hod_maths', ('maths_course_id', 'maths_session_id'), ('course_id', 'session_id')),
        ('dean_ps', ('course_id', 'session_id'), ('maths_course_id', 'maths_session_id')),
        ('dean_agric', ('maths_course_id', 'maths_session_id'), ('course_id', 'session_id')),
    ])
    def test_hods_and_deans_read_their_patch_and_nothing_else(
            self, appmod, world, login, actor, own, foreign):
        client = login(world['emails'][actor])
        for path in _reads(world, *own):
            assert client.get(path).status_code == 200, (actor, path)
        for path in _reads(world, *foreign):
            assert client.get(path).status_code in (302, 403, 404), (actor, path)

    def test_the_dap_reads_every_course_in_its_own_institution(self, appmod, world, login):
        dap = login(world['emails']['dap'])
        for keys in (('course_id', 'session_id'), ('maths_course_id', 'maths_session_id')):
            for path in _reads(world, *keys):
                assert dap.get(path).status_code == 200, path

    def test_a_supervisor_with_no_recorded_institution_matches_nothing(
            self, appmod, world, login):
        from models import db, User
        with appmod.app.app_context():
            user = User(full_name='Floating', email='floating@gmail.com', password=_hash(),
                        role='dap', institution='', email_verified=True)
            db.session.add(user)
            db.session.commit()
        client = login('floating@gmail.com')
        for path in _reads(world, 'course_id', 'session_id'):
            assert client.get(path).status_code in (302, 403, 404), path

    @pytest.mark.parametrize('actor', ['hod_cs', 'dean_ps', 'dap'])
    def test_supervisors_read_but_never_manage(self, appmod, world, login, actor):
        from models import db, ClassSession
        client = login(world['emails'][actor])
        sid, cid = world['session_id'], world['course_id']
        for method, path in (('GET', f'/api/qr_data/{sid}'),
                             ('GET', f'/api/session/{sid}/manual_code'),
                             ('POST', f'/session/{sid}/end'),
                             ('POST', f'/session/{sid}/delete'),
                             ('POST', f'/course/{cid}/start_session'),
                             ('POST', f'/course/{cid}/archive'),
                             ('POST', f'/delete_course/{cid}')):
            response = client.open(path, method=method)
            assert response.status_code in (302, 403, 404), (method, path)
        with appmod.app.app_context():
            assert db.session.get(ClassSession, sid).active is True


# ---------------------------------------------------------------------------
# 2, 3, 5, 9. Object-level permissions inside one university
# ---------------------------------------------------------------------------

class TestObjectLevel:

    def test_a_lecturer_cannot_run_a_course_they_do_not_teach(self, appmod, world, login):
        from models import db, ClassSession
        grace = login(world['lecturer_email'])
        sid, cid = world['maths_session_id'], world['maths_course_id']
        for method, path in (('POST', f'/session/{sid}/end'),
                             ('GET', f'/api/qr_data/{sid}'),
                             ('GET', f'/api/session/{sid}/attendees'),
                             ('POST', f'/course/{cid}/start_session'),
                             ('GET', f'/course/{cid}/download_csv'),
                             ('GET', f'/api/course/{cid}/students')):
            assert grace.open(path, method=method).status_code in (302, 403, 404), path
        with appmod.app.app_context():
            assert db.session.get(ClassSession, sid).active is True

    def test_an_invited_lecturer_teaches_but_does_not_own(self, appmod, world, login):
        from models import db, ClassSession, Course
        grace = login(world['lecturer_email'])
        sid, cid = world['session_id'], world['course_id']
        assert grace.get(f'/api/qr_data/{sid}').status_code == 200
        assert grace.get(f'/course/{cid}/download_csv').status_code == 200
        # Owner-only: destroying the register or renaming the course.
        grace.post(f'/session/{sid}/delete')
        grace.post(f'/delete_course/{cid}')
        grace.post(f'/course/{cid}/edit', data={'code': 'HIJ101', 'title': 'Renamed'})
        with appmod.app.app_context():
            assert db.session.get(ClassSession, sid) is not None
            course = db.session.get(Course, cid)
            assert course is not None and course.code == 'CSC201'
        assert grace.post(f'/session/{sid}/end').status_code in (200, 302)
        with appmod.app.app_context():
            assert db.session.get(ClassSession, sid).active is False

    def test_a_coordinator_cannot_touch_an_unrelated_course(self, appmod, world, login):
        from models import db, Course, User
        eve = login(world['outsider_email'])
        cid = world['course_id']
        eve.post(f'/course/{cid}/edit', data={'code': 'HIJ101', 'title': 'Hijacked'})
        eve.post(f'/course/{cid}/archive')
        eve.post(f'/delete_course/{cid}')
        eve.post('/add_instructor', data={'course_id': str(cid),
                                          'lecturer_email': world['outsider_email']})
        with appmod.app.app_context():
            course = db.session.get(Course, cid)
            assert (course.code, course.title, course.archived) == \
                ('CSC201', 'Data Structures', False)
            eve_row = User.query.filter_by(email=world['outsider_email']).one()
            assert course.instructors.filter(User.id == eve_row.id).first() is None

    def test_students_reach_no_staff_api(self, appmod, world, login):
        kemi = login(world['student_email'])
        sid, cid = world['session_id'], world['course_id']
        for path in (f'/api/qr_data/{sid}', f'/api/session/{sid}/manual_code',
                     f'/api/session/{sid}/attendees', f'/api/course/{cid}/students',
                     f'/api/course/{cid}/enrolled_students', f'/course/{cid}/download_csv',
                     f'/course/{cid}/analytics', f'/course/{cid}/audit',
                     f'/session/{sid}/attendance', '/lecturer_dashboard', '/hod_dashboard',
                     '/dean_dashboard', '/dap_dashboard', '/dap_analytics', '/classrooms'):
            response = kemi.get(path)
            assert response.status_code in (302, 403, 404), path
            assert b'Tayo Student' not in response.data, path

    def test_a_student_sees_only_their_own_history(self, appmod, world, login):
        tayo = login(world['other_student_email'])
        page = tayo.get('/student_dashboard')
        assert page.status_code == 200
        assert b'Kemi Student' not in page.data and b'20200001' not in page.data

    def test_a_queued_scan_cannot_be_replayed_onto_another_account(
            self, appmod, world, login):
        from models import Attendance
        tayo = login(world['other_student_email'])
        response = tayo.post('/mark_attendance', json=scan_body(
            appmod, world['session_id'], user_marker=world['student_id']))
        assert response.status_code in (403, 409)
        with appmod.app.app_context():
            assert Attendance.query.filter_by(session_id=world['session_id']).count() == 0


# ---------------------------------------------------------------------------
# Privilege escalation and authentication integrity
# ---------------------------------------------------------------------------

class TestPrivilegeEscalation:

    @pytest.mark.parametrize('field', ['staff_role', 'role'])
    @pytest.mark.parametrize('wanted', ['hod', 'dean', 'dap', 'HOD', 'Course Coordinator '])
    def test_signup_never_grants_a_supervisory_role(self, appmod, client, field, wanted):
        from models import User
        client.post('/signup', data={'full_name': 'Climber', 'email': 'climb@staff.funaab.edu.ng',
                                     'password': VALID_PASSWORD, field: wanted})
        with appmod.app.app_context():
            user = User.query.filter_by(email='climb@staff.funaab.edu.ng').one_or_none()
            if user is not None:
                assert appmod.normalize_role(user.role) not in ('hod', 'dean', 'dap')

    def test_a_student_signup_cannot_claim_a_staff_role(self, appmod, client):
        from models import User
        client.post('/signup', data={'full_name': 'Sneaky', 'email': 'sneak@student.funaab.edu.ng',
                                     'password': VALID_PASSWORD, 'staff_role': 'Lecturer'})
        with appmod.app.app_context():
            user = User.query.filter_by(email='sneak@student.funaab.edu.ng').one_or_none()
            assert user is None or appmod.normalize_role(user.role) == 'student'

    def test_users_cannot_edit_their_own_privileges(self, appmod, world, login):
        from models import db, User
        kemi = login(world['student_email'])
        kemi.post('/complete_profile', data={'full_name': 'Kemi Student', 'matric_no': '20200001',
                                             'level': '300', 'role': 'dap',
                                             'institution': B, 'department': 'Anything'})
        with appmod.app.app_context():
            user = db.session.get(User, world['student_id'])
            assert (appmod.normalize_role(user.role), user.institution) == ('student', A)

    def test_an_unconfirmed_staff_signup_cannot_act(self, appmod, client):
        """The gate restored by this change (see test_app.py for the full flow)."""
        appmod.REQUIRE_EMAIL_VERIFICATION = True
        try:
            client.post('/signup', data={'full_name': 'Squatter',
                                         'email': 'victim@staff.funaab.edu.ng',
                                         'password': VALID_PASSWORD,
                                         'staff_role': 'Course Coordinator'})
            login = appmod.app.test_client().post('/login', data={
                'email': 'victim@staff.funaab.edu.ng', 'password': VALID_PASSWORD})
            assert login.status_code == 200 and b'confirm your email' in login.data.lower()
        finally:
            appmod.REQUIRE_EMAIL_VERIFICATION = False


class TestCamposSignIn:
    """11. Expired, forged or replayed CampOS hand-offs."""

    def _claims(self, **overrides):
        import time
        now = int(time.time())
        claims = {'iss': 'campos-core', 'aud': 'scanmark', 'sub': 'u-1', 'jti': 'j-1',
                  'email': 'a@staff.funaab.edu.ng', 'institutionId': 'inst-a',
                  'institutionSlug': 'funaab', 'roles': ['lecturer'],
                  'iat': now - 5, 'exp': now + 55}
        claims.update(overrides)
        return claims

    def _token(self, claims, secret):
        import base64, hashlib, hmac, json
        enc = lambda raw: base64.urlsafe_b64encode(raw).rstrip(b'=').decode()
        head = enc(json.dumps({'alg': 'HS256', 'typ': 'JWT'}).encode())
        body = enc(json.dumps(claims).encode())
        sig = hmac.new(secret.encode(), f'{head}.{body}'.encode(), hashlib.sha256).digest()
        return f'{head}.{body}.{enc(sig)}'

    @pytest.mark.parametrize('overrides,secret', [
        ({'exp': 1, 'iat': 0}, 's' * 40),                   # expired
        ({}, 'not-the-shared-secret-at-all-xxxxxxxx'),       # forged signature
        ({'aud': 'campos-admin'}, 's' * 40),                 # someone else's token
        ({'iss': 'evil'}, 's' * 40),
        ({'institutionSlug': 'unilag', 'institutionId': 'inst-b'}, 's' * 40),  # other tenant
    ])
    def test_bad_tokens_are_refused(self, overrides, secret):
        from campos_integration import CamposIntegrationError, verify_campos_sso_token
        env = {'CAMPOS_SSO_SECRET': 's' * 40, 'CAMPOS_INSTITUTION_SLUG': 'funaab',
               'SCANMARK_ENV': 'development'}
        with pytest.raises(CamposIntegrationError):
            verify_campos_sso_token(self._token(self._claims(**overrides), secret), env=env)

    def test_a_callback_without_this_browsers_state_signs_nobody_in(self, appmod, client):
        response = client.get('/sso/callback?code=' + 'c' * 43 + '&state=forged-state')
        assert response.status_code in (302, 400, 403)
        with client.session_transaction() as session:
            assert '_user_id' not in session
        assert client.get('/lecturer_dashboard').status_code == 302
