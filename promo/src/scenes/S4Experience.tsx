import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import {
  AppNavbar,
  BrowserFrame,
  CourseCard,
  FA,
  Icon,
  PhoneFrame,
  ProjectorCard,
  ScannerScreen,
  SessionSheet,
  StudentPortal,
} from '../components/AppUI';
import { Backdrop, BlueprintGrid, Glow, useLayout } from '../components/core';
import { C, F, easeInOut, easeOut, lerp, prog } from '../theme';
import { CameraFeed } from './S3Solution';

/* ---------------------------------------------------------------- timing */
// local frames (scene starts at 474)
const STEP_AT = [0, 56, 108, 160, 240];
const STEPS = ['Open a session', 'Show the code', 'Scan', 'Verify', 'Recorded'];

/* ---------------------------------------------------------------- pieces */

const Cursor: React.FC<{ x: number; y: number; press: number }> = ({ x, y, press }) => (
  <div style={{ position: 'absolute', left: x, top: y, transform: `scale(${1 - Math.sin(press * Math.PI) * 0.18})`, transformOrigin: '4px 4px', zIndex: 20 }}>
    {press > 0 && press < 1 && (
      <div
        style={{
          position: 'absolute',
          left: 4 - 30 * press,
          top: 4 - 30 * press,
          width: 60 * press,
          height: 60 * press,
          borderRadius: '50%',
          border: `2px solid rgba(255,215,0,${1 - press})`,
        }}
      />
    )}
    <svg width={30} height={36} viewBox="0 0 30 36" style={{ filter: 'drop-shadow(0 6px 10px rgba(0,0,0,.35))' }}>
      <path d="M3 2 L3 28 L10 21.5 L15 33 L20 31 L15 19.5 L25 19.5 Z" fill="#fff" stroke="#0b1a12" strokeWidth={2} strokeLinejoin="round" />
    </svg>
  </div>
);

/** A tap on a touch screen: a soft expanding disc. */
const Tap: React.FC<{ x: number; y: number; p: number }> = ({ x, y, p }) =>
  p > 0 && p < 1 ? (
    <div
      style={{
        position: 'absolute',
        left: x - 34,
        top: y - 34,
        width: 68,
        height: 68,
        borderRadius: 34,
        background: `rgba(255,255,255,${0.45 * (1 - p)})`,
        transform: `scale(${0.4 + p})`,
        zIndex: 30,
      }}
    />
  ) : null;

/** Annotation chip, fixed in screen space above the connector. */
const Callout: React.FC<{ text: string; p: number }> = ({ text, p }) => {
  const { w, h, vertical } = useLayout();
  return (
    <div
      style={{
        position: 'absolute',
        left: 0,
        width: w,
        top: h - (vertical ? 250 : 96),
        display: 'flex',
        justifyContent: 'center',
        opacity: p,
        transform: `translateY(${(1 - p) * 16}px)`,
      }}
    >
      <div
        style={{
          display: 'flex',
          alignItems: 'center',
          gap: 14,
          padding: '14px 26px',
          borderRadius: 40,
          background: 'rgba(4,18,10,0.78)',
          border: '1px solid rgba(255,215,0,0.28)',
          backdropFilter: 'blur(12px)',
          fontFamily: F.mono,
          fontWeight: 700,
          fontSize: vertical ? 24 : 21,
          letterSpacing: '0.12em',
          textTransform: 'uppercase',
          color: C.white,
          whiteSpace: 'nowrap',
        }}
      >
        <span style={{ width: 10, height: 10, borderRadius: 5, background: C.gold, boxShadow: `0 0 14px ${C.gold}` }} />
        {text}
      </div>
    </div>
  );
};

const CHECKS = ['Signed code, still valid', 'Enrolled in CSC301', 'Class session open', 'Inside the classroom radius'];

/** What ScanMark checks before it writes the record (app.py: _check_attendance_target / geofence). */
const VerifyPanel: React.FC<{ f: number }> = ({ f }) => {
  const appear = prog(f, 158, 18, easeOut);
  const dot = prog(f, 170, 40, easeInOut);
  const ring = 0.5 + 0.5 * Math.sin(f / 8);
  const sx = lerp(dot, 170, 52);
  const sy = lerp(dot, -64, 26);
  return (
    <div
      style={{
        width: 540,
        padding: 30,
        borderRadius: 26,
        background: 'linear-gradient(160deg, rgba(255,255,255,0.08), rgba(255,255,255,0.03))',
        border: '1px solid rgba(255,255,255,0.12)',
        boxShadow: '0 40px 100px rgba(0,0,0,.45)',
        backdropFilter: 'blur(20px)',
        opacity: appear,
        transform: `translateX(${(1 - appear) * 60}px)`,
        boxSizing: 'border-box',
      }}
    >
      <div style={{ fontFamily: F.mono, fontWeight: 700, fontSize: 16, letterSpacing: '0.22em', color: C.mute }}>SCANMARK CHECKS</div>
      {/* map */}
      <div style={{ marginTop: 18, height: 230, borderRadius: 16, background: '#0a1a12', position: 'relative', overflow: 'hidden', border: '1px solid rgba(255,255,255,.06)' }}>
        <svg width={480} height={230} style={{ position: 'absolute', inset: 0 }}>
          {/* abstract campus: blocks and paths */}
          {[
            [20, 20, 120, 60],
            [160, 14, 90, 80],
            [330, 30, 130, 50],
            [30, 150, 100, 60],
            [330, 140, 120, 70],
            [180, 165, 110, 50],
          ].map(([x, y, w, h], i) => (
            <rect key={i} x={x} y={y} width={w} height={h} rx={6} fill="rgba(255,255,255,0.045)" />
          ))}
          <path d="M0 118 C 120 100, 260 140, 480 110" stroke="rgba(255,255,255,0.08)" strokeWidth={10} fill="none" />
          <path d="M290 0 C 270 80, 300 160, 280 230" stroke="rgba(255,255,255,0.06)" strokeWidth={8} fill="none" />
          <g transform="translate(240 112)">
            <circle r={84 + ring * 4} fill="rgba(0,168,84,0.10)" stroke={C.greenLight} strokeWidth={2} strokeDasharray="6 7" opacity={0.9} />
            <circle r={84 + 20 * ((f % 40) / 40)} fill="none" stroke={C.greenLight} strokeWidth={1.5} opacity={1 - (f % 40) / 40} />
            <line x1={0} y1={0} x2={sx} y2={sy} stroke="rgba(255,255,255,0.5)" strokeWidth={1.5} strokeDasharray="4 5" />
            <circle cx={sx} cy={sy} r={9} fill={C.signal} stroke="#fff" strokeWidth={2.5} />
            <circle cx={sx} cy={sy} r={18 + ring * 4} fill="none" stroke={C.signal} opacity={0.4} />
          </g>
        </svg>
        {/* classroom pin */}
        <div style={{ position: 'absolute', left: 240 - 11, top: 112 - 30, color: C.gold, fontSize: 30, lineHeight: 1 }}>
          <Icon g={FA.pin} size={28} color={C.gold} />
        </div>
        <div style={{ position: 'absolute', left: 14, bottom: 12, fontFamily: '"Poppins"', fontWeight: 600, fontSize: 14, color: C.white, display: 'flex', alignItems: 'center', gap: 8 }}>
          <Icon g={FA.school} size={13} color={C.gold} /> Lecture Theatre 2
        </div>
      </div>
      {/* checklist */}
      <div style={{ marginTop: 20, display: 'grid', gap: 12 }}>
        {CHECKS.map((t, i) => {
          const p = prog(f, 172 + i * 13, 12, easeOut);
          return (
            <div key={t} style={{ display: 'flex', alignItems: 'center', gap: 14, opacity: 0.35 + 0.65 * p }}>
              <div
                style={{
                  width: 30,
                  height: 30,
                  borderRadius: 15,
                  display: 'grid',
                  placeItems: 'center',
                  background: p > 0.5 ? C.signal : 'transparent',
                  border: `2px solid ${p > 0.5 ? C.signal : 'rgba(255,255,255,.25)'}`,
                  transform: `scale(${1 + Math.sin(p * Math.PI) * 0.25})`,
                }}
              >
                {p > 0.5 && <Icon g={FA.check} size={14} color="#04160c" />}
              </div>
              <div style={{ fontFamily: F.display, fontWeight: 600, fontSize: 24, color: C.white }}>{t}</div>
            </div>
          );
        })}
      </div>
    </div>
  );
};

const StepTracker: React.FC<{ f: number }> = ({ f }) => {
  const { vertical, w } = useLayout();
  const exitP = prog(f, 294, 12, easeInOut);
  const active = STEP_AT.reduce((a, at, i) => (f >= at ? i : a), 0);
  const appear = prog(f, 0, 18, easeOut);
  const fill = Math.min(1, (active + Math.min(1, (f - STEP_AT[active]) / 30)) / (STEPS.length - 1));
  const itemW = vertical ? 180 : 300;
  const total = itemW * (STEPS.length - 1);
  const x0 = (w - total) / 2;
  return (
    <div style={{ position: 'absolute', left: 0, top: vertical ? 150 : 46, width: w, height: 120, opacity: appear * (1 - exitP) }}>
      <div style={{ position: 'absolute', left: x0, top: 15, width: total, height: 2, background: 'rgba(255,255,255,0.12)' }} />
      <div style={{ position: 'absolute', left: x0, top: 15, width: total * fill, height: 2, background: `linear-gradient(90deg, ${C.greenLight}, ${C.gold})` }} />
      {STEPS.map((s, i) => {
        const done = i < active;
        const on = i === active;
        const x = x0 + i * itemW;
        const pop = prog(f, STEP_AT[i], 14, easeOut);
        return (
          <div key={s} style={{ position: 'absolute', left: x, top: 0, transform: 'translateX(-50%)', display: 'flex', flexDirection: 'column', alignItems: 'center' }}>
            <div
              style={{
                width: 32,
                height: 32,
                borderRadius: 16,
                display: 'grid',
                placeItems: 'center',
                background: on ? C.gold : done ? C.green : '#0b1b12',
                border: `2px solid ${on ? C.gold : done ? C.greenLight : 'rgba(255,255,255,0.2)'}`,
                fontFamily: F.mono,
                fontWeight: 800,
                fontSize: 13,
                color: on ? '#1a1400' : C.white,
                transform: `scale(${on ? 1 + Math.sin(pop * Math.PI) * 0.25 : 1})`,
                boxShadow: on ? `0 0 24px rgba(255,215,0,0.5)` : 'none',
              }}
            >
              {done ? <Icon g={FA.check} size={13} /> : `0${i + 1}`}
            </div>
            {(!vertical || on) && (
              <div
                style={{
                  marginTop: 12,
                  fontFamily: F.mono,
                  fontWeight: 700,
                  fontSize: vertical ? 22 : 18,
                  letterSpacing: '0.14em',
                  textTransform: 'uppercase',
                  color: on ? C.white : done ? C.mute : 'rgba(244,247,245,0.32)',
                  whiteSpace: 'nowrap',
                }}
              >
                {s}
              </div>
            )}
          </div>
        );
      })}
    </div>
  );
};

/* ------------------------------------------------------------------ scene */

/**
 * 0:15.8–0:26  THE EXPERIENCE
 * One continuous camera move across the real flow: the lecturer's dashboard,
 * the projector, the student's phone, the checks, and the register.
 */
export const S4Experience: React.FC = () => {
  const f = useCurrentFrame();
  const { vertical, w, h } = useLayout();

  // station positions in world space
  const A = { x: 0, y: 0 };
  const B = { x: 1600, y: 0 };
  const Cph = { x: 3000, y: vertical ? -260 : 0 };
  const Pnl = { x: vertical ? 3000 : 3470, y: vertical ? 560 : 0 };
  const D = { x: 5200, y: 0 };

  // camera keyframes: [frame, x, y, zoom]
  const z = vertical ? 0.86 : 1;
  const landKeys: Array<[number, number, number, number]> = [
    [0, A.x, A.y + 30, z * 1.26],
    [44, A.x + 50, A.y + 20, z * 1.16],
    [56, A.x + 50, A.y + 20, z * 1.16],
    [76, B.x, B.y + 30, z * 1.06],
    [108, B.x, B.y + 30, z * 1.1],
    [128, Cph.x, vertical ? 0 : 40, vertical ? z * 1.0 : z * 1.0],
    [160, Cph.x, vertical ? 0 : 40, vertical ? z * 1.0 : z * 1.03],
    [178, vertical ? Cph.x : 3270, vertical ? 150 : 40, vertical ? z * 0.84 : z * 1.0],
    [254, vertical ? Cph.x : 3270, vertical ? 150 : 40, vertical ? z * 0.84 : z * 1.03],
    [276, D.x, D.y + 20, vertical ? z * 0.9 : z * 1.18],
    [306, D.x, D.y + 30, vertical ? z * 0.9 : z * 1.24],
  ];
  // portrait: one subject at a time, framed to the width of the phone screen
  const vertKeys: Array<[number, number, number, number]> = [
    [0, A.x - 300, A.y + 30, 1.62],
    [44, A.x - 290, A.y + 20, 1.5],
    [56, A.x - 290, A.y + 20, 1.5],
    [76, B.x, B.y, 1.5],
    [108, B.x, B.y, 1.56],
    [128, Cph.x, Cph.y, 1.14],
    [160, Cph.x, Cph.y, 1.17],
    [180, Pnl.x, Pnl.y + 300, 1.62],
    [228, Pnl.x, Pnl.y + 300, 1.66],
    [244, Cph.x, Cph.y, 1.14],
    [258, Cph.x, Cph.y, 1.16],
    [278, D.x, D.y, 0.89],
    [306, D.x, D.y, 0.91],
  ];
  const keys = vertical ? vertKeys : landKeys;
  let cam = { x: keys[0][1], y: keys[0][2], z: keys[0][3] };
  for (let i = 0; i < keys.length - 1; i++) {
    const [f0, x0, y0, z0] = keys[i];
    const [f1, x1, y1, z1] = keys[i + 1];
    if (f >= f0) {
      const p = prog(f, f0, f1 - f0, easeInOut);
      cam = { x: lerp(p, x0, x1), y: lerp(p, y0, y1), z: lerp(p, z0, z1) };
    }
  }
  // motion blur proportional to camera speed
  const speed = (() => {
    for (let i = 0; i < keys.length - 1; i++) {
      const [f0, x0, , ] = keys[i];
      const [f1, x1] = keys[i + 1];
      if (f >= f0 && f < f1 && Math.abs(x1 - x0) > 200) {
        const p = (f - f0) / (f1 - f0);
        return Math.sin(p * Math.PI) * Math.abs(x1 - x0) / (f1 - f0);
      }
    }
    return 0;
  })();

  /* step 1 */
  const roomPulse = prog(f, 6, 16, easeOut);
  const curT = prog(f, 10, 24, easeInOut);
  const press1 = prog(f, 34, 10, easeOut);
  /* step 2 */
  const qrIn = prog(f, 62, 26, easeOut);
  const secs = f < 74 ? 3 : f < 84 ? 2 : f < 94 ? 1 : 12;
  const morph = prog(f, 92, 14, easeInOut);
  /* step 3 */
  const tap = prog(f, 116, 12, easeOut);
  const scanning = f >= 124;
  const align = prog(f, 126, 20, easeInOut);
  const found = f >= 146;
  /* step 4/5 */
  const phoneState: 'scanning' | 'found' | 'location' | 'success' =
    f >= 236 ? 'success' : f >= 160 ? 'location' : found ? 'found' : 'scanning';
  const portalBack = f >= 250;
  const banner = prog(f, 250, 14, easeOut);
  const newRow = prog(f, 268, 16, easeOut);
  const present = f >= 272 ? 15 : 14;
  const highlight = prog(f, 268, 10) * (1 - prog(f, 296, 10) * 0.5);

  const browserW = 1120;
  const browserH = 640;

  // connector between stations, drawn in world space
  const lineY = vertical ? 520 : 420;
  const travel = Math.max(0, Math.min(1, (cam.x - A.x) / (D.x - A.x)));

  const exit = prog(f, 292, 14, easeInOut);
  return (
    <AbsoluteFill style={{ opacity: 1 - exit, transform: `scale(${1 + exit * 0.06})`, filter: exit > 0 ? `blur(${exit * 10}px)` : undefined }}>
      <Backdrop glow="rgba(0,168,84,0.16)" glowY={55} />
      <BlueprintGrid opacity={0.05} offset={-cam.x * 0.15} />

      {/* world */}
      <div
        style={{
          position: 'absolute',
          left: w / 2,
          top: h / 2 + (vertical ? 60 : 80),
          transform: `scale(${cam.z}) translate(${-cam.x}px, ${-cam.y}px)`,
          filter: speed > 30 ? `blur(${Math.min(8, (speed - 30) / 12)}px)` : undefined,
        }}
      >
        {/* connector */}
        {!vertical && (
          <svg width={D.x + 1400} height={40} style={{ position: 'absolute', left: -700, top: lineY - 20, overflow: 'visible' }}>
            <line x1={0} x2={D.x + 1400} y1={20} y2={20} stroke="rgba(255,255,255,0.12)" strokeWidth={2} strokeDasharray="2 10" strokeLinecap="round" />
            <line x1={700} x2={700 + travel * D.x} y1={20} y2={20} stroke={C.greenLight} strokeWidth={2.5} opacity={0.8} />
            <circle cx={700 + travel * D.x} cy={20} r={7} fill={C.gold} />
            <circle cx={700 + travel * D.x} cy={20} r={16} fill="none" stroke={C.gold} opacity={0.4} />
            {[A, B, Cph, D].map((s, i) => (
              <circle key={i} cx={700 + s.x} cy={20} r={5} fill={travel * D.x >= s.x - 1 ? C.greenLight : 'rgba(255,255,255,0.3)'} />
            ))}
          </svg>
        )}

        {/* A: lecturer dashboard */}
        <div style={{ position: 'absolute', left: A.x - browserW / 2, top: A.y - browserH / 2 }}>
          <BrowserFrame width={browserW} height={browserH} url="ScanMark · Lecturer dashboard">
            <AppNavbar width={browserW} />
            <div style={{ padding: '26px 50px', fontFamily: '"Poppins"', color: C.appText }}>
              <div style={{ width: 30, height: 3, borderRadius: 2, background: 'linear-gradient(90deg,#005A2B,#FFD700)' }} />
              <div style={{ fontWeight: 700, fontSize: 26, marginTop: 10 }}>My Dashboard</div>
              <div style={{ fontSize: 13, color: C.appMuted }}>Manage your classes &amp; attendance records · 2026/2027 First Semester</div>
              <div style={{ display: 'flex', gap: 24, marginTop: 22, alignItems: 'flex-start' }}>
                <div style={{ boxShadow: roomPulse < 1 ? `0 0 0 ${8 * (1 - roomPulse)}px rgba(0,168,84,${0.3 * (1 - roomPulse)})` : undefined, borderRadius: 18 }}>
                  <CourseCard room="Lecture Theatre 2" press={press1} />
                </div>
                <div style={{ opacity: 0.55, filter: 'blur(0.5px)' }}>
                  <div style={{ width: 420, height: 380, borderRadius: 18, background: 'rgba(255,255,255,0.6)', padding: 22, boxSizing: 'border-box', position: 'relative', overflow: 'hidden' }}>
                    <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 3, background: 'linear-gradient(90deg, #005A2B, #00a854 70%, #FFD700)' }} />
                    <div style={{ fontWeight: 800, fontSize: 19, color: C.green }}>CSC305</div>
                    <div style={{ color: C.appMuted, fontSize: 14, marginTop: 6 }}>Software Engineering</div>
                    <div style={{ fontSize: 10.5, fontWeight: 700, letterSpacing: '0.08em', color: '#6b7785', marginTop: 4 }}>2026/2027 FIRST SEMESTER</div>
                    {[0, 1, 2].map((i) => (
                      <div key={i} style={{ height: 40, borderRadius: 10, background: 'rgba(0,0,0,.04)', marginTop: 14 }} />
                    ))}
                  </div>
                </div>
              </div>
            </div>
            <Cursor x={lerp(curT, 860, 380)} y={lerp(curT, 560, 345)} press={press1} />
          </BrowserFrame>
        </div>

        {/* B: projector */}
        <div style={{ position: 'absolute', left: B.x, top: B.y, transform: 'translate(-50%, -50%)' }}>
          <div style={{ opacity: prog(f, 50, 14), transform: `translateY(${(1 - prog(f, 50, 24, easeOut)) * 60}px)` }}>
            <ProjectorCard qrSize={330} qrReveal={qrIn} morph={morph} seconds={secs} codeBar={f < 94 ? 0.6 - (f - 60) * 0.004 : 0.98} code={f < 99 ? '54676383' : '54676383'} />
          </div>
        </div>

        {/* C: phone */}
        <div style={{ position: 'absolute', left: Cph.x, top: Cph.y, transform: 'translate(-50%, -50%)' }}>
          <div style={{ opacity: prog(f, 100, 12), transform: `translateY(${(1 - prog(f, 100, 26, easeOut)) * 120}px) rotate(${(1 - prog(f, 100, 26, easeOut)) * 6}deg)` }}>
            <PhoneFrame width={380}>
              {!scanning || portalBack ? (
                <StudentPortal press={tap} banner={banner} attended={portalBack ? 1 : 0} />
              ) : (
                <ScannerScreen
                  frame={f}
                  state={phoneState}
                  lock={prog(f, 146, 14, easeOut)}
                  feed={<CameraFeed f={f + 40} align={align} morph={1} />}
                />
              )}
              <Tap x={185} y={612} p={tap} />
            </PhoneFrame>
          </div>
          {phoneState === 'success' && !portalBack && (
            <Glow x={190} y={410} r={360} color="rgba(43,224,122,0.4)" opacity={1 - prog(f, 236, 14)} />
          )}
        </div>

        {/* C': verification */}
        <div style={{ position: 'absolute', left: Pnl.x, top: Pnl.y, transform: vertical ? 'translate(-50%, 0)' : 'translate(-30%, -50%)' }}>
          <VerifyPanel f={f} />
        </div>

        {/* D: the register */}
        <div style={{ position: 'absolute', left: D.x - 1180 / 2, top: D.y - 600 / 2 }}>
          <BrowserFrame width={1180} height={600} url="ScanMark · Session attendance">
            <AppNavbar width={1180} />
            <div style={{ padding: '24px 40px' }}>
              <SessionSheet width={1100} visibleRows={6} rowsFrom={8} newRow={newRow} present={present} highlight={highlight} />
            </div>
          </BrowserFrame>
        </div>
      </div>

      <StepTracker f={f} />
      <Callout text="Classroom pinned · Lecture Theatre 2" p={prog(f, 14, 14) * (1 - prog(f, 58, 10))} />
      <Callout text="Signed code · refreshes on its own" p={prog(f, 70, 14) * (1 - prog(f, 110, 10))} />
      <Callout text="Opens in the phone's browser" p={prog(f, 118, 14) * (1 - prog(f, 158, 10))} />
      <Callout text="Live on the lecturer's register" p={prog(f, 266, 14)} />
    </AbsoluteFill>
  );
};
