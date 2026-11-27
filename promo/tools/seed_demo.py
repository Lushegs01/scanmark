"""
Seed a disposable ScanMark database with demo data for capturing reference
screens of the real interface. Run with the same env as the server:

    python promo/tools/seed_demo.py   (from the repo root, ScanMark on sys.path)

Names are fictional. Never run against a real database.
"""
import json, os, pathlib, sys, datetime
ROOT = pathlib.Path(__file__).resolve().parents[2] / 'ScanMark'
sys.path.insert(0, str(ROOT))
os.environ.setdefault('SCANMARK_DISABLE_SCHEDULER', '1')
import app as scanmark  # noqa
from models import Classroom, Course, User, Attendance, db, enrollments  # noqa

PASSWORD = os.environ.get('DEMO_PASSWORD', 'demo-pass-123')
INST = 'funaab.edu.ng'
ROOM = {'lat': 7.226000, 'lon': 3.441000}
NAMES = ['Adaeze Okafor', 'Tunde Bakare', 'Fatima Bello', 'Chidi Nwosu', 'Kemi Adeyemi',
         'Ibrahim Musa', 'Zainab Lawal', 'Segun Ogunleye', 'Ngozi Eze', 'Bola Ajayi',
         'Yusuf Danjuma', 'Funmi Alade', 'Emeka Obi', 'Halima Sani', 'Dayo Olatunji',
         'Amaka Ibe', 'Gbenga Ojo', 'Aisha Umar', 'Kunle Adebayo', 'Chioma Uche']

def user(email, name, role, pw, **kw):
    u = User.query.filter_by(email=email).first()
    if u is None:
        u = User(full_name=name, email=email, password=pw, role=role, email_verified=True,
                 institution=INST, **kw)
        db.session.add(u); db.session.flush()
    return u

with scanmark.app.test_request_context():
    pw = scanmark.hash_password(PASSWORD)
    lec = user('o.adeyemi@staff.funaab.edu.ng', 'Dr. Olusola Adeyemi', 'course coordinator', pw)
    studs = [user(f's{n}@student.funaab.edu.ng', nm, 'student', pw,
                  matric_no=f'2021{n:04}', level='300') for n, nm in enumerate(NAMES)]
    c = Course.query.filter_by(code='CSC301', institution=INST).first()
    if c is None:
        c = Course(code='CSC301', title='Operating Systems', coordinator_id=lec.id, institution=INST)
        db.session.add(c); db.session.flush()
    c2 = Course.query.filter_by(code='CSC305', institution=INST).first()
    if c2 is None:
        c2 = Course(code='CSC305', title='Software Engineering', coordinator_id=lec.id, institution=INST)
        db.session.add(c2); db.session.flush()
    for s in studs:
        for cc in (c, c2):
            if not db.session.execute(enrollments.select().where(
                    enrollments.c.user_id == s.id, enrollments.c.course_id == cc.id)).first():
                db.session.execute(enrollments.insert(), {'user_id': s.id, 'course_id': cc.id})
    room = Classroom.query.filter_by(name='Lecture Theatre 2', institution=INST).first()
    if room is None:
        room = Classroom(name='Lecture Theatre 2', latitude=ROOM['lat'], longitude=ROOM['lon'],
                         accuracy_m=8, created_by_id=lec.id, institution=INST)
        db.session.add(room)
    db.session.commit()
    sess = scanmark.resume_or_start_session(c, force_new=True)
    scanmark.pin_session_to_classroom(sess, room)
    now = datetime.datetime.now(datetime.UTC).replace(tzinfo=None)
    for i, s in enumerate(studs[1:15]):
        if not Attendance.query.filter_by(student_id=s.id, session_id=sess.id).first():
            db.session.add(Attendance(student_id=s.id, course_id=c.id, session_id=sess.id,
                                      timestamp=now - datetime.timedelta(seconds=20 * (15 - i)),
                                      device_id=f'demo-{i}',
                                      submission_method='manual_code' if i == 6 else 'qr'))
    db.session.commit()
    print(json.dumps({'password': PASSWORD, 'lecturer': lec.email, 'student': studs[0].email,
                      'session_id': sess.id, 'course_id': c.id}))
