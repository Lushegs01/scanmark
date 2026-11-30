"""
GPS geofence: the server's decision, for both ways of marking attendance.

The decision policy under test (GPS.md, "The server's decision"):

  ACCEPT     distance <= radius + allowance, where the allowance is the
             reading's own error, capped at GEOFENCE_ACCURACY_ALLOWANCE_M and
             at half the room's radius (the room pin's error counts too).
  UNCERTAIN  refused as `imprecise_location` (reason 'boundary') when the
             reading's one-sigma error circle still reaches inside the room:
             the reading cannot tell inside from outside, so the phone
             re-measures and the student is not told "you are N m away".
  OUTSIDE    refused as `outside_geofence`, with the distance.

Plus the input rules: coordinates finite and in range, accuracy and fix age
required, finite and bounded; nothing the client computes (a distance, a
radius, a flag) is trusted. Automated evidence only — the physical-device
protocol is in GPS.md.
"""
import math

import pytest

from conftest import scan_body

ROOM = (7.2200, 3.4400)          # FUNAAB-ish
M_PER_DEG_LAT = 111_195.0        # Haversine with R = 6 371 000 m


def _at(metres_north, metres_east=0.0, accuracy=10, age=800):
    lat = ROOM[0] + metres_north / M_PER_DEG_LAT
    lon = ROOM[1] + metres_east / (M_PER_DEG_LAT * math.cos(math.radians(ROOM[0])))
    return {'lat': lat, 'lon': lon, 'accuracy_m': accuracy, 'location_age_ms': age}


def _pin(appmod, session_id, lat=ROOM[0], lon=ROOM[1], accuracy=None):
    with appmod.app.app_context():
        appmod.set_class_location(session_id, lat, lon, accuracy)


def _room(appmod, session_id, radius_m=None, accuracy_m=None):
    from models import db, ClassSession, Classroom
    with appmod.app.app_context():
        room = Classroom(name=f'Hall {radius_m}', latitude=ROOM[0], longitude=ROOM[1],
                         radius_m=radius_m, accuracy_m=accuracy_m, institution='funaab.edu.ng')
        db.session.add(room)
        db.session.commit()
        appmod.pin_session_to_classroom(db.session.get(ClassSession, session_id), room)


def _manual_code(appmod, session_id):
    return appmod.manual_code_payload(session_id)['code']


@pytest.fixture(params=['qr', 'manual_code'])
def submit(request, appmod, seed, login):
    """Submit a location by the parametrised method, as the signed-in student."""
    client = login(seed['student_email'])

    def _submit(location, **extra):
        body = {**location, **extra}
        if request.param == 'qr':
            return client.post('/mark_attendance',
                               json={**scan_body(appmod, seed['session_id']), **body})
        return client.post('/api/attendance/manual', json={
            'code': _manual_code(appmod, seed['session_id']),
            'session_id': seed['session_id'], **body})
    _submit.method = request.param
    return _submit


def _rows(appmod):
    from models import Attendance
    with appmod.app.app_context():
        return Attendance.query.count()


# ---------------------------------------------------------------------------
# Distance arithmetic
# ---------------------------------------------------------------------------

class TestHaversine:

    def test_known_distances(self, appmod):
        # One degree of latitude, and one of longitude at the equator.
        assert appmod.calculate_distance(0, 0, 1, 0) == pytest.approx(111_195, rel=1e-4)
        assert appmod.calculate_distance(0, 0, 0, 1) == pytest.approx(111_195, rel=1e-4)
        # Longitude shrinks with cos(latitude).
        assert appmod.calculate_distance(60, 0, 60, 1) == pytest.approx(55_597, rel=1e-3)
        assert appmod.calculate_distance(*ROOM, *ROOM) == 0

    def test_it_is_symmetric_and_stable_at_short_range(self, appmod):
        north = ROOM[0] + 50 / M_PER_DEG_LAT
        assert appmod.calculate_distance(*ROOM, north, ROOM[1]) == pytest.approx(50, abs=0.01)
        assert appmod.calculate_distance(north, ROOM[1], *ROOM) == pytest.approx(50, abs=0.01)

    def test_antipodes_do_not_blow_up(self, appmod):
        assert appmod.calculate_distance(0, 0, 0, 180) == pytest.approx(math.pi * 6_371_000)


class TestVerdict:

    @pytest.mark.parametrize('distance,radius,accuracy,expected', [
        (0, 100, 5, 'inside'),
        (100, 100, 0, 'inside'),        # exactly on the line is inside
        (104, 100, 5, 'inside'),        # within the reading's own (small) error
        (125, 100, 40, 'inside'),       # 25m cap
        (126, 100, 40, 'uncertain'),    # past the cap, but the circle reaches in
        (130, 100, 90, 'uncertain'),
        (130, 100, 10, 'outside'),      # sharp reading, clearly out
        (600, 100, 60, 'outside'),      # across campus
        (16, 30, 20, 'inside'),         # tight room: allowance <= radius / 2
        (46, 30, 20, 'uncertain'),
        (51, 30, 20, 'outside'),
    ])
    def test_three_way_policy(self, appmod, distance, radius, accuracy, expected):
        assert appmod.geofence_verdict(distance, radius, accuracy) == expected

    def test_acceptance_is_unchanged_by_the_uncertainty_band(self, appmod, monkeypatch):
        """The band only relabels refusals; it never admits anyone."""
        for sigma in (0.0, 1.0, 3.0):
            monkeypatch.setattr(appmod, 'GEOFENCE_UNCERTAIN_SIGMA', sigma)
            for distance in range(0, 400, 7):
                for accuracy in (0, 5, 20, 50, 100):
                    inside = distance <= 100 + appmod.geofence_allowance_m(accuracy, 100)
                    assert (appmod.geofence_verdict(distance, 100, accuracy) == 'inside') \
                        == inside

    def test_zero_sigma_restores_too_far_for_every_refusal(self, appmod, monkeypatch):
        monkeypatch.setattr(appmod, 'GEOFENCE_UNCERTAIN_SIGMA', 0.0)
        assert appmod.geofence_verdict(130, 100, 90) == 'outside'


# ---------------------------------------------------------------------------
# The decision through the real endpoints, QR and manual code alike
# ---------------------------------------------------------------------------

class TestGeofenceDecision:

    def test_inside_the_radius_is_recorded(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        response = submit(_at(40, accuracy=12))
        assert response.status_code == 200, response.get_json()
        assert _rows(appmod) == 1

    def test_outside_with_a_precise_fix_is_too_far(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        body = submit(_at(300, accuracy=8)).get_json()
        assert body['outcome'] == 'outside_geofence'
        assert 'You are 300m away (max 100m)' in body['message']
        assert _rows(appmod) == 0

    def test_a_vague_fix_at_the_boundary_is_not_called_too_far(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        response = submit(_at(140, accuracy=70))
        body = response.get_json()
        assert response.status_code == 422
        assert body['outcome'] == 'imprecise_location' and body['reason'] == 'boundary'
        assert 'away' not in body['message'] and '±70m' in body['message']
        assert 'distance_m' not in body
        assert _rows(appmod) == 0

    def test_a_better_second_reading_is_then_accepted(self, appmod, seed, submit):
        """Scenario B: the first reading is poor, the re-measured one is good."""
        _pin(appmod, seed['session_id'])
        assert submit(_at(140, accuracy=70)).status_code == 422
        assert submit(_at(60, accuracy=15)).status_code == 200
        assert _rows(appmod) == 1

    def test_beyond_the_accuracy_limit_is_imprecise(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        body = submit(_at(0, accuracy=appmod.GEOFENCE_MAX_ACCURACY_M + 1)).get_json()
        assert body['outcome'] == 'imprecise_location'
        assert 'reason' not in body

    def test_an_approximate_only_location_names_the_switch(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        body = submit(_at(0, accuracy=3000)).get_json()
        assert body['outcome'] == 'imprecise_location'
        assert 'Precise Location' in body['message']

    @pytest.mark.parametrize('age', [30001, 600000])
    def test_a_stale_fix_is_refused(self, appmod, seed, submit, age):
        _pin(appmod, seed['session_id'])
        assert submit(_at(0, age=age)).get_json()['outcome'] == 'stale_location'

    def test_a_fix_from_the_future_is_refused(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        assert submit(_at(0, age=-5)).get_json()['outcome'] == 'stale_location'

    @pytest.mark.parametrize('field,outcome', [
        ('accuracy_m', 'missing_location_accuracy'),
        ('location_age_ms', 'missing_location_age'),
        ('lat', 'missing_location'),
        ('lon', 'missing_location'),
    ])
    def test_a_missing_signal_is_refused_not_skipped(self, appmod, seed, submit, field, outcome):
        _pin(appmod, seed['session_id'])
        location = _at(0)
        del location[field]
        assert submit(location).get_json()['outcome'] == outcome
        assert _rows(appmod) == 0

    @pytest.mark.parametrize('lat,lon', [
        (91, 3.44), (-91, 3.44), (7.22, 181), (7.22, -181),
        ('NaN', 3.44), (7.22, 'Infinity'), ('-inf', 3.44),
        (True, 3.44), ([7.22], 3.44), ({'v': 1}, 3.44), ('7.22; DROP', 3.44), (None, None),
    ])
    def test_impossible_or_malformed_coordinates_are_refused(
            self, appmod, seed, submit, lat, lon):
        _pin(appmod, seed['session_id'])
        response = submit({**_at(0), 'lat': lat, 'lon': lon})
        assert response.status_code == 422
        assert response.get_json()['outcome'] in ('invalid_location', 'missing_location')

    @pytest.mark.parametrize('accuracy', [-1, 'NaN', float('inf'), True, '10', None])
    def test_malformed_accuracy_is_refused(self, appmod, seed, submit, accuracy):
        _pin(appmod, seed['session_id'])
        response = submit({**_at(0), 'accuracy_m': accuracy})
        assert response.status_code == 422

    def test_latitude_and_longitude_swapped_is_refused_not_accepted(
            self, appmod, seed, submit):
        """(3.44, 7.22) is ~420km from (7.22, 3.44): a client bug cannot pass."""
        _pin(appmod, seed['session_id'])
        response = submit({**_at(0), 'lat': ROOM[1], 'lon': ROOM[0]})
        assert response.get_json()['outcome'] == 'outside_geofence'
        assert _rows(appmod) == 0

    def test_a_client_supplied_distance_or_radius_is_ignored(self, appmod, seed, submit):
        _pin(appmod, seed['session_id'])
        response = submit(_at(900, accuracy=5), distance_m=0, radius_m=5000,
                          geofence=False, inside=True, accuracy_allowance_m=10000)
        assert response.get_json()['outcome'] == 'outside_geofence'
        assert _rows(appmod) == 0


class TestClassroomOverrides:

    def test_a_wider_room_radius_admits_what_the_default_refuses(self, appmod, seed, submit):
        _room(appmod, seed['session_id'], radius_m=250)
        assert submit(_at(200, accuracy=10)).status_code == 200

    def test_a_tight_room_radius_refuses_what_the_default_admits(self, appmod, seed, submit):
        _room(appmod, seed['session_id'], radius_m=20)
        body = submit(_at(60, accuracy=5)).get_json()
        assert body['outcome'] == 'outside_geofence'
        assert '(max 20m)' in body['message']

    def test_an_unset_room_radius_uses_the_server_default(self, appmod, seed, submit):
        _room(appmod, seed['session_id'], radius_m=None)
        assert submit(_at(95, accuracy=5)).status_code == 200

    def test_a_vague_room_pin_never_makes_the_student_re_measure(self, appmod, seed, submit):
        """The pin's error is fixed; only the student's own error is 'uncertain'."""
        _room(appmod, seed['session_id'], radius_m=None, accuracy_m=90)
        assert submit(_at(127, accuracy=5)).get_json()['outcome'] == 'outside_geofence'


class TestNoClassroom:

    def test_required_geofence_with_no_pin_refuses_and_names_the_lecturer(
            self, appmod, seed, submit, monkeypatch):
        monkeypatch.setattr(appmod, 'GEOFENCE_REQUIRED', True)
        body = submit(_at(0)).get_json()
        assert body['outcome'] == 'no_class_location'
        assert 'lecturer' in body['message']
