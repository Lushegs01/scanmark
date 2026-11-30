"""
End-to-end: the four workstreams together, in one deployment.

Scenario H then A, B and G, against the real gunicorn process:

  H  an OLDER production database (pre-versioning schema, historical scans
     saved before sessions existed) is upgraded with `migrate.py upgrade`,
     and the web process boots against it;
  A  a student scans with a good fix in a classroom whose geofence is
     REQUIRED (the shipped default) and gets a confirmation only once the
     row is committed;
  B  another student's first indoor reading is too vague to decide; they
     are told so (not "too far"), re-measure, and are recorded;
  G  a student and a supervisor from a second university try the first
     university's session and its register, and are refused.

C (Redis outage), D (database saturation), E (lost response) and F (restart
during delivery) are in test_resilience.py, each against the same harness.
"""
import pytest

import live_harness as live
from test_migrations import OLDER_SCHEMA

BACKENDS = ['sqlite', pytest.param('postgresql', marks=pytest.mark.skipif(
    live.postgres_base_url() is None, reason='runs when the suite runs against PostgreSQL'))]
ROOM = (7.2200, 3.4400)


def _at(metres, accuracy):
    return {'lat': ROOM[0] + metres / 111_195.0, 'lon': ROOM[1],
            'accuracy_m': accuracy, 'location_age_ms': 700}


@pytest.fixture(params=BACKENDS)
def upgraded(request, tmp_path):
    statements = OLDER_SCHEMA
    if request.param == 'sqlite':
        statements = tuple(s.replace('SERIAL PRIMARY KEY', 'INTEGER PRIMARY KEY')
                           for s in statements)
    else:
        # The legacy rows carry explicit ids; advance the sequences as a real
        # database's own inserts would have.
        statements = statements + tuple(
            f"SELECT setval(pg_get_serial_sequence('\"{table}\"', 'id'), "
            f"(SELECT max(id) FROM \"{table}\"))"
            for table in ('user', 'course', 'class_session', 'attendance'))
    database = live.ScratchDatabase(request.param, tmp_path, before_migrate=statements)
    yield database
    database.close()


def test_upgrade_then_a_class_with_poor_gps_and_a_cross_tenant_attempt(upgraded):
    db = upgraded
    # --- H: the history survived the upgrade -------------------------------
    assert db.scalar('SELECT count(*) FROM attendance') == 3
    assert db.scalar('SELECT count(*) FROM attendance WHERE session_id IS NULL') == 0
    assert (db.scalar('SELECT version_num FROM alembic_version'),) == \
        live.schema_version.script_heads()

    people = live.seed(db, institutions=('funaab.edu.ng', 'unilag.edu.ng'), students=2,
                       code='CSC305')
    a, b = people['funaab.edu.ng'], people['unilag.edu.ng']
    db.execute("INSERT INTO classroom (institution, name, latitude, longitude, created_at) "
               "VALUES ('funaab.edu.ng', 'LT1', :lat, :lon, CURRENT_TIMESTAMP)",
               lat=ROOM[0], lon=ROOM[1])
    room = db.scalar("SELECT id FROM classroom WHERE name = 'LT1'")
    db.execute('UPDATE class_session SET classroom_id = :r WHERE id = :s',
               r=room, s=a['session_id'])
    db.execute("INSERT INTO \"user\" (full_name, email, password, role, institution, "
               "email_verified) SELECT 'Dap B', 'dap@staff.unilag.edu.ng', password, 'dap', "
               "'unilag.edu.ng', TRUE FROM \"user\" WHERE email = :e", e=b['coordinator_email'])

    app = live.LiveApp(db.url, GEOFENCE_REQUIRED='true')
    try:
        sid = a['session_id']
        # --- A ----------------------------------------------------------------
        first = app.client(a['student_emails'][0])
        response = first.post(app.base + '/mark_attendance',
                              json=live.scan_body(sid, **_at(30, 12)), timeout=15)
        assert response.status_code == 200, response.text
        assert response.json()['status'] == 'success'
        assert db.scalar('SELECT count(*) FROM attendance WHERE student_id = :s',
                         s=a['student_ids'][0]) == 1     # confirmed => committed

        # --- B ----------------------------------------------------------------
        second = app.client(a['student_emails'][1])
        vague = second.post(app.base + '/mark_attendance',
                            json=live.scan_body(sid, **_at(150, 80)), timeout=15)
        assert vague.status_code == 422
        assert vague.json()['outcome'] == 'imprecise_location'
        assert 'away' not in vague.json()['message']
        sharp = second.post(app.base + '/mark_attendance',
                            json=live.scan_body(sid, **_at(55, 14)), timeout=15)
        assert sharp.status_code == 200, sharp.text

        # --- G ----------------------------------------------------------------
        intruder = app.client(b['student_emails'][0])
        refused = intruder.post(app.base + '/mark_attendance',
                                json=live.scan_body(sid, **_at(10, 5)), timeout=15)
        assert refused.status_code == 403
        dap_b = app.client('dap@staff.unilag.edu.ng')
        for path in (f"/course/{a['course_id']}/download_csv",
                     f"/session/{sid}/attendance", f"/course/{a['course_id']}/analytics"):
            leak = dap_b.get(app.base + path, timeout=15, allow_redirects=False)
            assert leak.status_code in (302, 403, 404), path
            assert 'S0.Funaab' not in leak.text and 'FUNAAB0' not in leak.text
    finally:
        app.stop()

    assert db.scalar('SELECT count(*) FROM attendance WHERE session_id = :s',
                     s=a['session_id']) == 2
    assert db.scalar('SELECT count(*) FROM (SELECT student_id, session_id FROM attendance '
                     'GROUP BY student_id, session_id HAVING count(*) > 1) d') == 0
