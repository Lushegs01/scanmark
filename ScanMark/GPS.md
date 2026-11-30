# Location verification (GPS)

Browser location is a **verification signal, not proof of presence**. The
coordinates are reported by the phone and can be overridden by a determined
user (developer tools, mock-location apps). The geofence removes the trivial
paths — attending from home, sending no location, sending a stale or vague
one — and is enforced **on the server**, alongside the QR token or rotating
code. Nothing here should be described as anti-spoofing.

## How a reading is acquired (`static/attendance-common.js`)

One shared high-accuracy watch serves the scanner and the code box on a page.

| Behaviour | Why |
|---|---|
| Location is requested only when the student starts (opens the camera, focuses the code box), and released when they finish | no background tracking; the GPS is warm by the time they submit |
| `enableHighAccuracy: true`, `maximumAge: 0`, `timeout: 15000` on the watch | a fresh satellite/Wi-Fi fix, not a cached one |
| Network (Wi-Fi/cell) fix requested after 3 s with nothing | indoors, a high-accuracy watch can hunt for satellites for a long time; the network fix often answers in a second and is better inside a building |
| The **best** recent reading is used, not the latest | indoor readings wander (±15 m, then ±60 m); posting the worst of the last ten seconds caused false refusals |
| A vague-but-usable reading waits up to 2 s for a sharper one; a precise one goes at once | most phones narrow within a second or two of starting |
| Readings older than 10 s (half the server's 30 s limit) are ignored; when nothing fresh is in hand a new reading is forced with `maximumAge: 0` | Android hands back last-known locations — minutes or hours old — indoors |
| Fix age is measured from **arrival** on a monotonic clock, with GPS-vs-phone clock skew learned from consecutive live readings | a phone clock minutes fast used to make every fix look stale, forever |
| Implausible readings (non-finite, out of range, `0,0`, missing accuracy) are waited past, never posted | some Android stacks report null-island or null accuracy while warming up |
| A whole budget of 12 s, then an explanation | the page is never blocked indefinitely |
| Returning to the page after >5 s away discards old readings and restarts a silent watch | iOS Safari suspends a watch in the background and often never resumes it |
| A denial stops the watch; a later grant (Permissions API `change`) restarts it without a reload | students fix the setting and come back |
| After a location refusal, the next attempt only uses a reading that arrived **after** the refused one | re-posting the same cached reading gets the same answer |

## The server's decision (`_enforce_classroom_geofence`, `geofence_verdict`)

Inputs are the raw reading only: `lat`, `lon`, `accuracy_m`, `location_age_ms`.
Anything else a client sends (a distance, a radius, a "skip" flag) is ignored.

1. **Validate.** Coordinates must be finite numbers within ±90/±180 (booleans,
   strings, `NaN`, `Infinity` refused). `accuracy_m` and `location_age_ms` are
   **required**, finite and non-negative; a fix older than
   `GEOFENCE_MAX_LOCATION_AGE_MS` (30 s) is stale; accuracy worse than
   `GEOFENCE_MAX_ACCURACY_M` (defaults to the radius) is refused as imprecise,
   and worse than 1 km is identified as an *approximate-only* permission.
2. **Distance**: Haversine (R = 6 371 000 m), from the room's pin — a saved
   classroom's coordinates, or the lecturer's live pin.
3. **Verdict**, with `radius` = the classroom's own `radius_m` override or
   `GEOFENCE_RADIUS_M`:

| Verdict | Rule | Result |
|---|---|---|
| inside | `distance ≤ radius + allowance` | recorded |
| uncertain | otherwise, and `distance − σ·accuracy ≤ radius` | refused, `imprecise_location`, `reason: "boundary"`; the phone re-measures |
| outside | otherwise | refused, `outside_geofence`, with the distance |

`allowance = min(error, GEOFENCE_ACCURACY_ALLOWANCE_M (25 m), radius / 2)`,
where `error` is the student's reported accuracy combined (root-sum-square) with
the pin's own measured error when it has one. `σ` is `GEOFENCE_UNCERTAIN_SIGMA`
(default 1; 0 disables the band).

### Why this balance

- **Acceptance is bounded and unchanged by the uncertainty band.** The only
  slack is the allowance, capped three ways — never more than the reading's own
  error, never more than 25 m, never more than half a tight room. Simply
  accepting every reading whose accuracy circle touches the room would let any
  phone reporting a vague fix pass, since accuracy is self-reported. That was
  rejected.
- **What the band changes is the message.** A ±80 m indoor reading 140 m from a
  100 m fence cannot tell the back row from the car park. It used to be refused
  as "Too far from the classroom. You are 140m away", which the student — sitting
  in the room — reads as a bug. It is now "Your location reading (±80m) is not
  precise enough to confirm you are inside the classroom…", and the scanner and
  code box automatically take a fresh reading (up to 3 and 2 times). A sharp
  reading that is clearly outside is still told the distance.
- **Only the student's error widens the band**, not the pin's: re-measuring the
  phone cannot fix a vaguely pinned room, so that case keeps `outside_geofence`
  (and the lecturer is responsible for re-pinning the room).
- **Classroom overrides** (`Classroom.radius_m`, 5–2000 m) are preserved and
  drive both the acceptance and the uncertainty band.
- `test_gps.py::TestVerdict::test_acceptance_is_unchanged_by_the_uncertainty_band`
  checks the first property exhaustively over a grid of distances and accuracies.

## What the student is told

| Situation | Message (gist) | Action offered |
|---|---|---|
| Permission denied | "Location is blocked…" with the exact switch for iPhone (Settings › Privacy & Security › Location Services › browser › While Using + Precise; Safari aA › Website Settings) or Android (address-bar icon › Permissions › Location) | fix the setting; the page restarts on its own when granted |
| Location services off / position unavailable | "Your phone could not work out where it is. Turn on Location… and Wi-Fi" | settings |
| Waiting for a fix | "Finding your location…", then "Sharpening your location (±Nm)…" | none needed |
| Timeout | "Could not get a location fix in time. Turn on Wi-Fi… step towards a window or doorway" | retry |
| Approximate-only (iOS Precise Location off, Android approximate) | "Your phone is only sharing an approximate location (±Nkm). Turn on Precise Location…" | settings |
| Too imprecise | "Your location is only accurate to ±Nm…" | Wi-Fi, window, retry |
| Uncertain at the boundary | "Your location reading (±Nm) is not precise enough to confirm you are inside the classroom. Hold your phone still…" | automatic re-measure, then retry |
| Outside | "Too far from the classroom. You are Nm away (max Rm)." | — |
| No Geolocation API | "Geolocation is not supported by this browser." | another browser |
| Network lost after the reading | "Connection lost — we could not confirm your attendance yet", and the page checks with the server when the signal returns | automatic |

Messages never show internal thresholds beyond the room's own radius and the
reading's own accuracy, which the student already has.

## Known platform limitations

- **Indoors**, GPS is weak and phones fall back to Wi-Fi/cell positioning.
  With Wi-Fi switched off, many phones cannot do better than ±100–500 m inside a
  concrete hall. The messages tell students to turn Wi-Fi on (it helps even
  unconnected).
- **iOS Safari** suspends `watchPosition` in the background and frequently does
  not resume it; the page restarts the watch on return. iOS has no Permissions
  API for geolocation before Safari 16. A denied permission in iOS Settings
  cannot be re-prompted from the page — only changed in Settings.
- **Android "approximate location"** (Android 12+) and **iOS Precise Location
  off** report 1–5 km accuracy; nothing the page can do helps until the user
  changes it.
- **Installed PWA** (home-screen): uses the browser's permission on Android;
  on iOS it has its own permission, separate from Safari's.
- **Laptops** have no GPS: a projector laptop's pin is refused if vaguer than
  `GEOFENCE_MAX_PIN_ACCURACY_M`; rooms should be pinned once from a phone and
  saved as a Classroom.
- **Mock location** apps and devtools sensors can report any coordinates and
  accuracy. That is why the register is evidence of a submission with a fresh,
  precise, in-fence reading and a live QR/code — not of a body in a seat.

## Automated evidence

- `test_gps.py` — the server decision through both endpoints (QR and manual
  code): inside, outside, exact boundary, allowance caps, boundary uncertainty,
  re-measure then accept, poor/missing/malformed accuracy, stale and future
  fixes, invalid and malformed coordinates, latitude/longitude swapped,
  client-supplied distance ignored, classroom radius overrides, vague room
  pins, no classroom set; plus Haversine against known distances.
- `test_student_journey.py` — allowance and pin-error rules.
- `test_location_browser.cjs` (`node --test`) — the locator against scripted
  fake Geolocation APIs reproducing real device faults (fast/slow clocks,
  microsecond and rollover timestamps, cached last-known fixes, glitches, slow
  narrowing, approximate-only, denial and later grant, timeouts, no API,
  payload field order, platform-specific wording for iPhone/Android/Samsung).
- `e2e/location.e2e.cjs` — Playwright with emulated geolocation against a
  running server (see `e2e/README.md`).

These simulate device behaviour; **they are not physical-device evidence.**

## Physical-device test protocol

Not yet executed as part of this change — no physical devices were available
to the engineer. Run it before relying on the new boundary behaviour in a
real semester, and record results in the table at the end.

**Setup.** Staging deployment with HTTPS (geolocation requires a secure
context). One classroom saved from a phone standing at the room's centre
(record its accuracy). Default `GEOFENCE_RADIUS_M=100` unless the room has an
override. A lecturer account projecting a session; one student account per
device. Note each device's model, OS version and browser version.

**Devices** (minimum): a current iPhone (Safari), an iPhone in Chrome, a
current mid-range Android (Chrome), a low-end Android (≤3 GB RAM, Android
10–12, Chrome or the vendor browser), and the same low-end phone as an
installed PWA.

For each device run every case below and record: outcome code shown, time from
tapping scan to confirmation, the accuracy shown during "Sharpening…", and
whether the student needed to do anything.

| # | Case | How | Expected |
|---|---|---|---|
| 1 | Indoors, centre of the room, Wi-Fi on | sit at the centre | recorded, < 10 s |
| 2 | Indoors, back row of a large hall | sit at the far wall | recorded, or "not precise enough" then recorded after re-measure — never "too far" |
| 3 | Indoors, Wi-Fi off | disable Wi-Fi | recorded or "not precise enough"/"only accurate to"; message mentions Wi-Fi |
| 4 | Outside the entrance, ~20–40 m from the room | stand at the door | recorded if within radius+allowance; otherwise "too far" with a plausible distance |
| 5 | 300 m away, outdoors | walk away | "too far", distance within ±30 m of the true distance |
| 6 | Location services off at OS level | OS settings | "could not work out where it is…" naming the setting |
| 7 | Permission previously denied for the site | deny, reload | "Location is blocked…" with the right path; grant in settings, return: works without reload (Android/Chrome); iOS needs the Settings change |
| 8 | Precise Location off (iOS) / approximate (Android 12+) | OS settings | "only sharing an approximate location" within ~5 s |
| 9 | Background then foreground | open the scanner, switch apps 10 s, return, scan | a fresh reading is taken; not refused as stale |
| 10 | Weak network (2G/3G or throttled to 50 kbps / 500 ms RTT) | phone hotspot or throttling proxy (`loadtest/journey/throttle_proxy.py`) | confirmation arrives or "retrying"; never a false success |
| 11 | Network drop after the reading | airplane mode right after "Marking attendance…" | "Waiting for signal…" / "could not confirm yet"; turn network back on → confirmed exactly once (check the register) |
| 12 | Manual code path | repeat 1, 2 and 11 using the 8-digit code | as above |

Record results:

| Date | Device / OS / browser | Case | Outcome | Time | Notes |
|---|---|---|---|---|---|
| | | | | | |
