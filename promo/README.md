# ScanMark — promotional film

A 40-second product film for ScanMark, built as code: React + TypeScript on
[Remotion](https://www.remotion.dev), with an original score and sound design
synthesised in Python. Everything on screen and in the mix is rebuilt from a
deterministic timeline, so any frame can be re-rendered identically.

> **Class time is for learning. Not chasing attendance.**

## Deliverables

| File | What |
|---|---|
| `deliverables/scanmark-master-16x9.mp4` | Master, 1920×1080, 30 fps, H.264 + AAC 320k stereo, with narration |
| `deliverables/scanmark-master-16x9-no-narration.mp4` | Same picture, music + sound design only |
| `deliverables/scanmark-vertical-9x16.mp4` | 1080×1920 social cut, re-laid-out for portrait, captions burned in |
| `deliverables/captions/scanmark-promo.en.srt` / `.vtt` | Narration captions for the 16:9 versions |
| `deliverables/contact-sheet-*.png` | Review frames, one every second |
| `deliverables/audio/` | Final mixes (-14 LUFS) and stems (music, sfx, narration) as lossless 48 kHz FLAC, plus licensing |

## Reproduce the render

Requirements: Node 18+, Python 3.10+ with `numpy`, `ffmpeg` on `PATH`.

```bash
cd promo
npm ci
python3 -m pip install numpy
python3 audio/build_audio.py          # score, sound design, VO placement → public/audio/*.wav
npm run render:master                 # → out/scanmark-master-16x9.mp4
npm run render:nonarr                 # → out/scanmark-master-16x9-no-narration.mp4
npm run render:vertical               # → out/scanmark-vertical-9x16.mp4
python3 tools/make_captions.py        # → deliverables/captions/*.srt|vtt
```

`npm run studio` opens Remotion Studio to scrub the timeline and edit live.

`remotion.config.ts` points Remotion at a pre-installed Chromium headless
shell when one exists at the Playwright path; on any other machine it is
skipped and Remotion downloads its own browser.

### End-card URL

The end card shows a URL only when one is supplied, because no public
production URL could be verified while making this film (the repository only
names `scanmark.funaab.edu.ng` as an *example* `PUBLIC_ORIGIN`). Once the live
address is confirmed:

```bash
npx remotion render src/index.ts ScanMarkMaster out/scanmark-master-16x9.mp4 \
  --props='{"audio":"master","captions":false,"ctaUrl":"scanmark.example.edu"}'
```

## Structure

```
promo/
  src/
    Root.tsx              three compositions: ScanMarkMaster, ScanMarkMasterNoVO, ScanMarkVertical
    Film.tsx              scene timeline (frame boundaries) + audio + captions
    theme.ts              palette (ScanMark/FUNAAB green + gold), type, easing curves, helpers
    fonts.ts              local font loading (no network at render time)
    vo.json               narration lines and the frame each one lands on
    logo-geometry.json    the ScanMark mark as vectors, fitted from static/logo.png
    components/
      core.tsx            layout context (16:9 / 9:16), backdrop, grain, kinetic type
      QR.tsx              live QR codes (real ScanMark token format) + the vector logo mark
      AppUI.tsx           rebuilt ScanMark screens: navbar, lecturer course card,
                          projector page, student portal, camera scanner, session register
      Captions.tsx        burned-in captions (vertical cut)
    scenes/
      S1Hook.tsx          0:00–0:04  the line
      S2Problem.tsx       0:04–0:10  register, roll call, lost lecture time
      S3Solution.tsx      0:10–0:16  the mark assembles; the phone locks onto the projector
      S4Experience.tsx    0:16–0:26  the full flow on one camera move
      S5Value.tsx         0:26–0:33  three outcomes, three audiences
      S6Brand.tsx         0:33–0:40  end card
  audio/
    build_audio.py        the whole score + sound design, cue list in frames
    source/               the narration take and its 16 split lines
    LICENSE.md            licensing for every audio asset and font
  public/                 fonts, logo, rendered mixes
  reference/app-screens/  captures of the real app the UI rebuilds were matched to
  tools/
    seed_demo.py          seeds a disposable local ScanMark with demo data
    capture_screens.cjs   captures the reference screens with Playwright
    fit_logo.py           fits the vector mark to static/logo.png
    stills.mjs, sheet.py  review stills and contact sheets
    vo_separation.py      mix QC: narration level over music/sfx per line
```

## Every claim, checked against the code

The film shows only what ScanMark does. Where it shows a mechanism, this is
where it lives:

| On screen | In the product |
|---|---|
| Lecturer starts attendance from the course card, classroom chosen | `templates/lecturer_dashboard.html` (classroom select + *Start Attendance*) |
| Projector page: "Scan to Mark Attendance", QR, 8-digit fallback code, "QR code refreshes in …s", classroom | `templates/generate_qr.html` |
| "Signed code · refreshes on its own" | QR token `S{session}|{ts}|{HMAC}`; `QR_TOKEN_TTL` (12 s by default) |
| Student portal, *Start Camera & Scan*, the camera overlay and its states | `templates/student_dashboard.html`, `templates/_scanner.html`, `static/scanner.js` |
| "Opens in the phone's browser" | ScanMark is a web app (PWA manifest); the scanner runs in the browser |
| Checks: signed & valid code, enrolment, class open, inside the classroom radius | `mark_attendance` → token check, `not_enrolled`, `session_ended`, geofence (`GEOFENCE_RADIUS_M`, `GEOFENCE_REQUIRED`) in `app.py` |
| "Attendance successfully marked for CSC301." | success message in `app.py` |
| Session register: present of roster (%), time marked, method (QR scan / Manual code), Live, CSV | `templates/session_attendance.html`, per-session CSV |
| Course analytics, audit log, HOD · Dean · DAP views | `analytics*.html`, `audit_log.html`, `hod_/dean_/dap_dashboard.html` |

Deliberately **not** claimed: offline use, fraud-proofing, location accuracy
guarantees, uptime, capacity, or any measured time saving. The bar chart in
scene 5 is a shape with no figures; every name, matric number and time is
fictional demo data, the same data used to capture `reference/app-screens`.
