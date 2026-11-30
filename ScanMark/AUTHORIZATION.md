# Authorization and tenant isolation

ScanMark serves several universities from one deployment. Every request's
identity, role and institution come from the **server-side** account row
(`current_user`, loaded from the session and checked against the account's
security stamp on every request). Nothing the browser sends — a URL id, a form
field, a JSON key, local storage, a hidden input — can choose an institution,
a role or a scope.

## Roles

| Role | How it is obtained | Reads | Manages |
|---|---|---|---|
| Student | Self-signup with an institution or personal address; **email confirmation required** | Their own attendance and dashboard | Their own attendance submissions; their name, matric number and level |
| Lecturer | Self-signup from `@staff.<institution>`; **email confirmation required** (CampOS / Google sign-in prove the address and need none) | Courses they teach | Sessions of courses they teach (start, end, QR, manual code, classroom) |
| Course Coordinator | As Lecturer | Courses they coordinate or teach | As Lecturer, plus owner-only actions on courses they **created**: edit, archive, delete, delete a session, invite instructors |
| HOD | Signed CampOS launch scope, or a deliberate database change | Courses in their **department**, in their **institution** | Nothing |
| Dean | As HOD | Courses in their **faculty**, in their **institution** | Nothing |
| DAP | As HOD | Every course in their **institution** | Nothing |

HOD, Dean and DAP are never self-assigned: the signup form only offers
`Lecturer` and `Course Coordinator` (an allowlist), and only to a staff address.

## The boundaries, in order

Every grant is the intersection of these, checked on the server:

1. **Authenticated** (`@login_required`, or `_json_auth_refusal` on the JSON
   attendance APIs). Unauthenticated → redirect to `/login` (pages) or 401 (APIs).
2. **Institution.** A user's institution is `institution_of(current_user)`
   (stored on the row; derived from the address when not yet stored). Queries
   filter on it (`institution_matches`), and per-object checks compare it.
3. **Role**, normalised (`normalize_role`) so `'Lecturer'` and `'lecturer'` are
   the same post.
4. **Scope inside the institution**: department (HOD), faculty (Dean), course
   assignment (lecturer, coordinator), course ownership (owner-only actions),
   or self (student).
5. **Object.** The object named in the URL is loaded and checked against 2–4
   (`_is_course_authorized`, `_attendance_authorized`, `_owns_course`,
   `_my_classroom`, `_managed_event_or_abort`, `_attendance_target`).

Fail-closed rules: an unknown role reaches no dashboard; a supervisor whose
institution, department or faculty is not recorded matches **nothing**; an
empty value never matches an empty value.

### The fix that motivated this document

`_attendance_authorized` granted HOD and Dean read access by matching the
department or faculty **name** only, and DAP access to **every course on the
instance**. Department and faculty names collide across universities (every
university has "Computer Science" in "Physical Sciences"), so an HOD, Dean or
DAP at one university could open another university's attendance register,
per-session sheet, CSV export, analytics and audit trail by changing the id in
the URL — 15 of 15 probed endpoint/role pairs leaked. The dashboards were
scoped correctly; the per-object check was not. It now requires the same,
recorded institution before any supervisory grant.

## Endpoint inventory

Generated from the URL map (`app.url_map`) and the guard each view calls.
"Teacher" = coordinator or invited instructor of that course. "Owner" = the
coordinator who created it. "Supervisor" = HOD/Dean/DAP within their scope and
institution.

### Public by design

| Method | Path | Notes |
|---|---|---|
| GET | `/`, `/livez`, `/healthz`, `/service-worker.js` | no data |
| GET, POST | `/login`, `/signup`, `/forgot_password`, `/reset_password/<token>` | rate-limited per (IP, email) and per network; limits stay enforced in-process during a Redis outage |
| GET | `/verify_email/<token>` · POST `/resend_verification` | signed, expiring tokens |
| GET | `/sso/start`, `/sso/callback`, `/login/google`, `/authorize/google` | CampOS: browser-bound state nonce, server-to-server one-time code exchange, HS256 JWT with `iss`, `aud`, `exp`/`iat`, lifetime and institution lock all verified |
| GET | `/internal/metrics` | `Authorization: Bearer $METRICS_TOKEN`; 404 in production without it |
| GET, POST | `/event/<token>`, GET `/api/event/<token>/count` | walk-up event check-in; the random 40+ char token is the credential |

### Students

| Method | Path | Rule |
|---|---|---|
| GET | `/student_dashboard`, `/scan_page` | self |
| GET, POST | `/complete_profile` | self; students only; name, matric, level only |
| POST | `/register_course` | course must be in the student's institution |
| POST | `/mark_attendance` | enrolled in the token's session; session open; geofence; a queued scan's `user_marker` must be the signed-in user |
| GET | `/api/attendance/manual/sessions` | the student's own open classes |
| POST | `/api/attendance/manual` | as `/mark_attendance`; wrong-code guard fails closed without Redis |

### Teaching (course-scoped)

| Method | Path | Rule |
|---|---|---|
| GET | `/lecturer_dashboard` | lecturer or coordinator; own courses |
| POST | `/add_course` | coordinator; institution taken from the account, never the form |
| GET, POST | `/course/<id>/edit` · POST `/course/<id>/archive`, `/delete_course/<id>`, `/session/<id>/delete`, `/add_instructor` | **owner**; an instructor must be in the same institution |
| POST | `/generate_qr/<id>`, `/course/<id>/start_session`, `/session/<id>/end`, `/session/<id>/set_location`, `/set_location/<id>`, `/session/<id>/classroom` | teacher; a classroom must be in the teacher's institution |
| GET | `/session/<id>/qr`, `/session/<id>/live`, `/api/qr_data/<id>`, `/api/session/<id>/manual_code`, `/api/session/<id>/attendees`, `/api/course/<id>/students`, `/api/course/<id>/enrolled_students` | teacher |
| GET | `/classrooms` · POST `/classrooms/add`, `/classrooms/<id>/delete`, `/classrooms/<id>/radius` | staff; rooms of their own institution only |

### Reading registers (teacher or supervisor)

| Method | Path | Rule |
|---|---|---|
| GET | `/course/<id>/attendance`, `/session/<id>/attendance`, `/course/<id>/download_csv`, `/course/<id>/analytics`, `/course/<id>/audit` | `_attendance_authorized`: teacher, or supervisor whose institution **and** department/faculty contain the course |
| GET | `/hod_dashboard`, `/hod_analytics` | HOD; own department in own institution |
| GET | `/dean_dashboard` | Dean; own faculty in own institution |
| GET | `/dap_dashboard`, `/dap_analytics` | DAP; own institution |

### Events (hosts)

| Method | Path | Rule |
|---|---|---|
| GET | `/events` · GET, POST `/events/new` | `can_host_events` (staff, or `EVENT_ADMIN_EMAILS`) |
| GET, POST | `/event/<token>/admin`, `/manage`, `/attendees`, `/attendees.csv`, `/qr.png`, `/edit`, `/close`, `/open`, `/delete`; GET `/api/event/<token>/live` | `_managed_event_or_abort`: the event's creator or an event admin |

### Other

| Method | Path | Rule |
|---|---|---|
| GET | `/dashboard`, `/account_pending` | authenticated; redirects by role |
| POST | `/logout` | authenticated |

## Adding a protected endpoint

1. `@login_required` (or `_json_auth_refusal` for a JSON API that must answer
   401 rather than redirect).
2. Load the object by id, then **check it** with the existing helper that
   matches the action — `_is_course_authorized` (manage), `_attendance_authorized`
   (read register), `_owns_course` (destroy/rename), `_my_classroom`,
   `_managed_event_or_abort`. Do not write a new comparison inline.
3. For lists, filter the query on the institution
   (`institution_matches(Model.institution, institution_of(current_user))`) and
   the scope, in SQL — never by filtering in Python after loading.
4. Never read an institution, role, department, faculty or owner from the
   request. If the client must choose among the user's own objects, take the
   id and run step 2.
5. Refuse with 403/404 (or a redirect for pages); never return 200 with an
   error message in the body for a foreign object.
6. Run `python -m pytest test_authorization.py`. The cross-institution sweep is
   generated from the URL map, so any route taking `course_id`, `session_id`,
   `classroom_id` or `token` is attacked by every role automatically; add a
   positive test for the role that *should* have access.

## Testing authorization changes

```bash
python -m pytest test_authorization.py -q
```

Covers: every protected route and method unauthenticated; every object route
and method attacked by a student, lecturer, coordinator, HOD, Dean and DAP of
another university (no leak, no 200, no 5xx, and institution B's rows unchanged
afterwards); HOD/Dean/DAP scope inside one university, positive and negative;
supervisors cannot manage; lecturers cannot run courses they do not teach;
invited instructors cannot destroy; coordinators cannot touch unrelated
courses; students reach no staff API; queued scans cannot be replayed onto
another account; institution named in a form body is ignored; signup cannot
grant HOD/Dean/DAP or staff roles to a student address; unconfirmed staff
cannot act; expired, forged, wrong-audience, wrong-issuer and other-tenant
CampOS tokens are rejected; an SSO callback without this browser's state signs
nobody in; metrics are not public in production.
