/**
 * Faithful, animatable rebuilds of real ScanMark screens.
 * Every label, layout and colour here is taken from the app's templates and
 * style.css (see reference/app-screens for the captures they were matched to).
 * Sizes are in the app's own CSS pixels; scale the parents, not these.
 */
import React from 'react';
import { C } from '../theme';
import { QR, TOKENS } from './QR';

const P = '"Poppins", sans-serif';
const MONO = 'ui-monospace, "JetBrains Mono", monospace';

export const Icon: React.FC<{ g: string; size?: number; color?: string; style?: React.CSSProperties }> = ({
  g,
  size = 14,
  color = 'currentColor',
  style,
}) => (
  <span style={{ fontFamily: 'FA', fontWeight: 900, fontSize: size, color, lineHeight: 1, display: 'inline-block', ...style }}>
    {g}
  </span>
);
export const FA = {
  qrcode: '',
  pin: '',
  camera: '',
  keyboard: '',
  list: '',
  download: '',
  chart: '',
  expand: '',
  check: '',
  circleCheck: '',
  circle: '',
  pen: '',
  eye: '',
  userPlus: '',
  userCircle: '',
  calendar: '',
  moon: '',
  signOut: '',
  plus: '+',
  fileCsv: '',
  users: '',
  clock: '',
  lock: '',
  school: '',
  arrowLeft: '',
  layers: '',
  grad: '',
  crosshairs: '',
  chartLine: '',
  mobile: '',
  display: '',
  userTie: '',
} as const;

/* ------------------------------------------------------------------ chrome */

export const AppNavbar: React.FC<{ width: number; user?: string; compact?: boolean }> = ({
  width,
  user = 'Dr. Olusola Adeyemi',
  compact,
}) => (
  <div
    style={{
      width,
      height: compact ? 56 : 60,
      background: C.navbar,
      borderBottom: '1px solid rgba(255,215,0,0.18)',
      display: 'flex',
      alignItems: 'center',
      justifyContent: 'space-between',
      padding: compact ? '0 16px' : '0 50px',
      boxSizing: 'border-box',
      fontFamily: P,
      color: '#fff',
    }}
  >
    <div style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
      <Icon g={FA.qrcode} size={16} color={C.gold} />
      <span style={{ fontWeight: 800, fontSize: 21 }}>
        Scan<span style={{ color: C.gold }}>Mark</span>
      </span>
    </div>
    {compact ? (
      <div style={{ display: 'flex', gap: 12, alignItems: 'center' }}>
        <div style={{ width: 32, height: 32, borderRadius: 16, border: '1px solid rgba(255,215,0,.4)', display: 'grid', placeItems: 'center', background: 'rgba(255,215,0,.08)' }}>
          <Icon g={FA.moon} size={13} color={C.gold} />
        </div>
        <div style={{ width: 20, display: 'grid', gap: 4 }}>
          {[0, 1, 2].map((i) => (
            <div key={i} style={{ height: 2, background: 'rgba(255,255,255,.85)', borderRadius: 1 }} />
          ))}
        </div>
      </div>
    ) : (
      <div style={{ display: 'flex', gap: 22, alignItems: 'center', fontSize: 13 }}>
        <span style={{ fontWeight: 500 }}>
          <Icon g={FA.calendar} size={12} /> &nbsp;Events
        </span>
        <span style={{ opacity: 0.75 }}>
          <Icon g={FA.userCircle} size={12} /> &nbsp;{user}
        </span>
        <div style={{ width: 32, height: 32, borderRadius: 16, border: '1px solid rgba(255,215,0,.4)', display: 'grid', placeItems: 'center', background: 'rgba(255,215,0,.08)' }}>
          <Icon g={FA.moon} size={12} color={C.gold} />
        </div>
        <span style={{ fontWeight: 600 }}>
          <Icon g={FA.signOut} size={12} /> &nbsp;Logout
        </span>
      </div>
    )}
  </div>
);

/** Browser window around an app page. */
export const BrowserFrame: React.FC<{ width: number; height: number; url?: string; children: React.ReactNode; style?: React.CSSProperties }> = ({
  width,
  height,
  url = 'ScanMark',
  children,
  style,
}) => (
  <div
    style={{
      width,
      height,
      borderRadius: 14,
      overflow: 'hidden',
      background: C.appBg,
      boxShadow: '0 40px 120px rgba(0,0,0,0.55), 0 0 0 1px rgba(255,255,255,0.08)',
      display: 'flex',
      flexDirection: 'column',
      ...style,
    }}
  >
    <div style={{ height: 34, background: '#0d1a13', display: 'flex', alignItems: 'center', gap: 7, padding: '0 14px', flexShrink: 0 }}>
      {['#ff5f57', '#febc2e', '#28c840'].map((c) => (
        <div key={c} style={{ width: 11, height: 11, borderRadius: 6, background: c, opacity: 0.85 }} />
      ))}
      <div
        style={{
          marginLeft: 16,
          flex: 1,
          maxWidth: 420,
          height: 20,
          borderRadius: 6,
          background: 'rgba(255,255,255,0.07)',
          color: 'rgba(255,255,255,0.55)',
          fontFamily: P,
          fontSize: 11,
          display: 'flex',
          alignItems: 'center',
          paddingLeft: 10,
          gap: 6,
        }}
      >
        <Icon g={FA.lock} size={9} /> {url}
      </div>
    </div>
    <div style={{ flex: 1, position: 'relative', overflow: 'hidden', background: 'linear-gradient(145deg, #ecf7f0 0%, #e8f3f8 55%, #eff0f8 100%)' }}>
      {children}
    </div>
  </div>
);

/* --------------------------------------------------------------- lecturer */

const btn: React.CSSProperties = {
  borderRadius: 10,
  fontFamily: P,
  fontWeight: 600,
  fontSize: 14,
  display: 'flex',
  alignItems: 'center',
  justifyContent: 'center',
  gap: 8,
};

/** Lecturer dashboard course card (templates/lecturer_dashboard.html). */
export const CourseCard: React.FC<{
  room?: string; // shown in the classroom select
  press?: number; // 0→1 button press
  started?: number; // 0→1 swaps to the "Resume Live Class" state
}> = ({ room, press = 0, started = 0 }) => {
  const sc = 1 - Math.sin(Math.min(1, press) * Math.PI) * 0.05;
  return (
    <div
      style={{
        width: 420,
        background: 'rgba(255,255,255,0.86)',
        borderRadius: 18,
        boxShadow: '0 4px 24px rgba(0,90,43,0.09), 0 1px 4px rgba(0,0,0,0.04)',
        padding: '22px 22px 20px',
        fontFamily: P,
        color: C.appText,
        position: 'relative',
        overflow: 'hidden',
        boxSizing: 'border-box',
      }}
    >
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, height: 3, background: 'linear-gradient(90deg, #005A2B, #00a854 70%, #FFD700)' }} />
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <div style={{ fontWeight: 800, fontSize: 19, color: C.green, letterSpacing: '0.02em' }}>CSC301</div>
        <div style={{ border: '1px solid rgba(0,0,0,.08)', borderRadius: 8, padding: '2px 8px', fontSize: 11, fontWeight: 600 }}>
          <Icon g={FA.users} size={9} /> 20
        </div>
      </div>
      <div style={{ color: C.appMuted, fontSize: 14, marginTop: 6 }}>Operating Systems</div>
      <div style={{ fontSize: 10.5, fontWeight: 700, letterSpacing: '0.08em', color: '#6b7785', marginTop: 4 }}>2026/2027 FIRST SEMESTER</div>
      {started > 0.5 ? (
        <div style={{ ...btn, background: C.danger, color: '#fff', height: 38, marginTop: 14 }}>
          <Icon g={FA.circle} size={9} /> Resume Live Class
        </div>
      ) : null}
      <div
        style={{
          marginTop: 14,
          height: 42,
          border: room ? '1.5px solid rgba(0,122,61,.45)' : '1px solid rgba(0,0,0,.09)',
          borderRadius: 10,
          display: 'flex',
          alignItems: 'center',
          background: '#fff',
          overflow: 'hidden',
        }}
      >
        <div style={{ width: 38, height: '100%', display: 'grid', placeItems: 'center', borderRight: '1px solid rgba(0,0,0,.07)', color: room ? C.greenMid : '#555' }}>
          <Icon g={FA.pin} size={13} />
        </div>
        <div style={{ paddingLeft: 14, fontSize: 14, color: room ? C.appText : '#555', fontWeight: room ? 600 : 400 }}>
          {room ?? 'Choose the classroom…'}
        </div>
      </div>
      <div style={{ marginTop: 10, height: 44, display: 'flex', border: '1px solid rgba(0,0,0,.08)', borderRadius: 10, overflow: 'visible', background: '#f6f8f7' }}>
        <div style={{ flex: 1, display: 'flex', alignItems: 'center', paddingLeft: 16, fontSize: 14 }}>Lecture</div>
        <div
          style={{
            ...btn,
            width: 186,
            background: `linear-gradient(135deg, ${C.green}, ${C.greenMid})`,
            color: '#fff',
            transform: `scale(${sc})`,
            boxShadow: `0 6px 18px rgba(0,90,43,${0.25 + press * 0.2})`,
          }}
        >
          <Icon g={FA.qrcode} size={13} /> Start Attendance
        </div>
      </div>
      <div style={{ display: 'flex', gap: 10, marginTop: 14 }}>
        <div style={{ ...btn, flex: 1, height: 38, background: '#fff', boxShadow: '0 1px 4px rgba(0,0,0,.05)' }}>
          <Icon g={FA.pen} size={12} /> Edit course
        </div>
        <div style={{ ...btn, width: 64, height: 38, background: '#fff', boxShadow: '0 1px 4px rgba(0,0,0,.05)' }}>
          <Icon g={FA.eye} size={13} />
        </div>
      </div>
      <div style={{ display: 'flex', gap: 10, marginTop: 10 }}>
        <div style={{ ...btn, flex: 0.8, height: 38, background: '#fff' }}>
          <Icon g={FA.list} size={11} /> List
        </div>
        <div style={{ ...btn, flex: 1, height: 38, border: '1px solid rgba(0,90,43,.3)', color: C.green }}>
          <Icon g={FA.download} size={11} /> CSV
        </div>
        <div style={{ ...btn, flex: 1.4, height: 38, background: C.green, color: '#fff' }}>
          <Icon g={FA.chart} size={11} /> Analytics
        </div>
      </div>
    </div>
  );
};

/* -------------------------------------------------------------- projector */

/** The projector page card (templates/generate_qr.html). */
export const ProjectorCard: React.FC<{
  qrSize?: number;
  qrReveal?: number;
  morph?: number;
  seconds?: number;
  code?: string;
  codeBar?: number;
  minimal?: boolean; // only the QR + code, no chrome below
}> = ({ qrSize = 330, qrReveal = 1, morph = 0, seconds = 15, code = '54676383', codeBar = 0.72, minimal }) => (
  <div
    style={{
      width: qrSize + 110,
      background: 'rgba(250,252,251,0.97)',
      borderRadius: 18,
      padding: '30px 34px 28px',
      fontFamily: P,
      color: C.appText,
      textAlign: 'center',
      boxShadow: '0 30px 90px rgba(0,0,0,0.45)',
      boxSizing: 'border-box',
    }}
  >
    <div style={{ fontWeight: 700, fontSize: 25, lineHeight: 1.15 }}>Scan to Mark Attendance</div>
    <div style={{ fontWeight: 700, fontSize: 18, color: '#0d6b36', marginTop: 4 }}>CSC301 — Operating Systems</div>
    <div style={{ display: 'flex', justifyContent: 'center', alignItems: 'center', gap: 6, marginTop: 6, whiteSpace: 'nowrap' }}>
      <span style={{ background: '#198754', color: '#fff', fontSize: 9.5, fontWeight: 600, padding: '3px 7px', borderRadius: 5 }}>Lecture on 27 Nov 2026</span>
      <span style={{ fontSize: 11, color: C.appMuted }}>Friday, 27 November 2026, 10:14 AM</span>
    </div>
    <div style={{ fontSize: 10.5, color: C.appMuted, marginTop: 4, whiteSpace: 'nowrap' }}>2026/2027 First Semester · 20 students on today's roster</div>
    <div style={{ margin: '18px auto 0', width: qrSize, border: '4px solid #198754', borderRadius: 9, overflow: 'hidden', boxSizing: 'border-box' }}>
      <QR text={TOKENS[0]} morphTo={TOKENS[1]} morph={morph} size={qrSize - 8} reveal={qrReveal} quiet={3} />
    </div>
    <div style={{ margin: '12px auto 0', width: qrSize * 0.82, border: '2.5px solid #000', borderRadius: 10, padding: '6px 12px 6px', background: '#fff', color: '#000' }}>
      <div style={{ fontFamily: MONO, fontWeight: 800, fontSize: 34, letterSpacing: '0.06em', lineHeight: 1.1 }}>
        {code.slice(0, 4)}&nbsp;{code.slice(4)}
      </div>
      <div style={{ fontSize: 10.5, fontWeight: 600, marginTop: 2 }}>Can't scan the QR? Enter this code in ScanMark.</div>
      <div style={{ height: 4, background: '#e9ecef', borderRadius: 2, marginTop: 6, overflow: 'hidden' }}>
        <div style={{ width: `${codeBar * 100}%`, height: '100%', background: '#198754' }} />
      </div>
    </div>
    {!minimal && (
      <>
        <div style={{ fontSize: 13, color: C.appMuted, marginTop: 12 }}>
          QR code refreshes in <b style={{ color: C.danger }}>{seconds}</b>s
        </div>
        <div style={{ marginTop: 10, background: '#e6efe9', border: '1px solid #c9dccf', borderRadius: 9, padding: '8px 0', fontSize: 13 }}>
          <b>Classroom:</b> Lecture Theatre 2 ✅
        </div>
      </>
    )}
  </div>
);

/* ------------------------------------------------------------------ phone */

export const PhoneFrame: React.FC<{ width?: number; children: React.ReactNode; style?: React.CSSProperties }> = ({
  width = 390,
  children,
  style,
}) => {
  const h = width * 2.165;
  const bezel = width * 0.035;
  return (
    <div
      style={{
        width,
        height: h,
        borderRadius: width * 0.16,
        padding: bezel,
        boxSizing: 'border-box',
        background: 'linear-gradient(145deg, #2c3430, #0c100e 40%, #1d2421)',
        boxShadow:
          '0 60px 140px rgba(0,0,0,0.65), 0 0 0 1.5px rgba(255,255,255,0.12) inset, 0 0 0 1px rgba(0,0,0,0.9)',
        position: 'relative',
        ...style,
      }}
    >
      <div style={{ width: '100%', height: '100%', borderRadius: width * 0.13, overflow: 'hidden', position: 'relative', background: '#000' }}>
        {children}
        {/* dynamic island */}
        <div
          style={{
            position: 'absolute',
            top: width * 0.03,
            left: '50%',
            transform: 'translateX(-50%)',
            width: width * 0.3,
            height: width * 0.085,
            borderRadius: width * 0.05,
            background: '#000',
            zIndex: 50,
          }}
        />
      </div>
    </div>
  );
};

/** Student portal (templates/student_dashboard.html), top of the page. */
export const StudentPortal: React.FC<{ press?: number; banner?: number; attended?: number }> = ({
  press = 0,
  banner = 0,
  attended = 0,
}) => {
  const sc = 1 - Math.sin(Math.min(1, press) * Math.PI) * 0.05;
  return (
    <div style={{ width: '100%', height: '100%', background: 'linear-gradient(160deg, #ecf7f0 0%, #e8f3f8 60%, #eff0f8 100%)', fontFamily: P, color: C.appText }}>
      <div style={{ height: 44, background: C.navbar }} />
      <AppNavbar width={376} compact />
      <div style={{ padding: '20px 16px 0' }}>
        <div style={{ width: 26, height: 3, borderRadius: 2, background: 'linear-gradient(90deg,#005A2B,#FFD700)' }} />
        <div style={{ fontWeight: 700, fontSize: 24, marginTop: 10 }}>My Portal</div>
        <div style={{ fontSize: 13, color: C.appMuted, marginTop: 2 }}>
          Welcome back, <b style={{ color: '#4a5568' }}>Adaeze Okafor</b>
        </div>
        {banner > 0 && (
          <div
            style={{
              marginTop: 14,
              background: '#d1e7dd',
              border: '1px solid #a3cfbb',
              color: '#0a3622',
              borderRadius: 10,
              padding: '10px 12px',
              fontSize: 13,
              fontWeight: 700,
              textAlign: 'center',
              opacity: banner,
              transform: `translateY(${(1 - banner) * -10}px)`,
            }}
          >
            Attendance successfully marked for CSC301.
          </div>
        )}
        <div style={{ display: 'flex', gap: 10, marginTop: 14 }}>
          {[
            ['📚', '2', 'COURSES'],
            ['✅', String(attended), 'CLASSES ATTENDED'],
          ].map(([e, n, l]) => (
            <div key={l} style={{ flex: 1, background: 'rgba(255,255,255,.8)', borderRadius: 16, padding: '14px 0 12px', textAlign: 'center', boxShadow: '0 4px 18px rgba(0,90,43,.07)' }}>
              <div style={{ fontSize: 20 }}>{e}</div>
              <div style={{ fontWeight: 800, fontSize: 24, color: C.green, lineHeight: 1.2 }}>{n}</div>
              <div style={{ fontSize: 9, fontWeight: 600, letterSpacing: '0.1em', color: '#6b7785' }}>{l}</div>
            </div>
          ))}
        </div>
        <div style={{ fontSize: 10, fontWeight: 700, letterSpacing: '0.12em', color: '#6b7785', marginTop: 18 }}>
          <Icon g={FA.calendar} size={10} /> &nbsp;MARK ATTENDANCE
        </div>
        <div style={{ background: 'rgba(255,255,255,.85)', borderRadius: 16, padding: 16, marginTop: 10, boxShadow: '0 4px 18px rgba(0,90,43,.07)' }}>
          <div style={{ display: 'flex', gap: 12 }}>
            <div style={{ width: 42, height: 42, borderRadius: 11, background: C.green, display: 'grid', placeItems: 'center' }}>
              <Icon g={FA.qrcode} size={18} color="#fff" />
            </div>
            <div>
              <div style={{ fontSize: 9, fontWeight: 700, letterSpacing: '0.1em', color: '#6b7785' }}>METHOD 1</div>
              <div style={{ fontWeight: 700, fontSize: 17 }}>Scan QR Code</div>
              <div style={{ fontSize: 12, color: C.appMuted }}>Point your camera at the lecturer's QR code</div>
            </div>
          </div>
          <div
            style={{
              ...btn,
              marginTop: 14,
              height: 44,
              background: `linear-gradient(135deg, ${C.green}, ${C.greenMid})`,
              color: '#fff',
              fontWeight: 700,
              transform: `scale(${sc})`,
            }}
          >
            <Icon g={FA.camera} size={14} /> Start Camera &amp; Scan
          </div>
        </div>
      </div>
    </div>
  );
};

/**
 * The camera overlay (templates/_scanner.html): live feed, darkened surround,
 * neon frame with corners and a sweeping scan line, status pill.
 */
export const ScannerScreen: React.FC<{
  frame: number;
  feed: React.ReactNode; // what the camera sees
  state: 'scanning' | 'found' | 'location' | 'success';
  lock?: number; // 0→1 success pulse
}> = ({ frame, feed, state, lock = 0 }) => {
  const g = C.scannerGreen;
  const pulse = 0.5 + 0.5 * Math.sin((frame / 30) * Math.PI);
  const lineY = state === 'scanning' ? (Math.sin((frame / 60) * Math.PI * 2 - Math.PI / 2) * 0.5 + 0.5) * 100 : 50;
  const fs = 236;
  const label = {
    scanning: '🔍 Scanning...',
    found: 'QR code found',
    location: 'Confirming location...',
    success: 'Attendance marked ✓',
  }[state];
  const ok = state !== 'scanning';
  return (
    <div style={{ position: 'absolute', inset: 0, background: '#000', overflow: 'hidden', fontFamily: P }}>
      <div style={{ position: 'absolute', inset: 0 }}>{feed}</div>
      {/* frame + surround */}
      <div
        style={{
          position: 'absolute',
          left: '50%',
          top: '50%',
          width: fs,
          height: fs,
          transform: `translate(-50%,-50%) scale(${1 + Math.sin(lock * Math.PI) * 0.06})`,
          border: `3px solid ${g}`,
          borderRadius: 22,
          boxShadow: `0 0 0 999px rgba(0,0,0,${0.5 + pulse * 0.08}), 0 0 ${20 + pulse * 18 + lock * 30}px ${g}`,
        }}
      >
        {[
          { top: -4, left: -4, borderRight: 'none', borderBottom: 'none', borderRadius: '22px 0 0 0' },
          { top: -4, right: -4, borderLeft: 'none', borderBottom: 'none', borderRadius: '0 22px 0 0' },
          { bottom: -4, left: -4, borderRight: 'none', borderTop: 'none', borderRadius: '0 0 0 22px' },
          { bottom: -4, right: -4, borderLeft: 'none', borderTop: 'none', borderRadius: '0 0 22px 0' },
        ].map((s, i) => (
          <div key={i} style={{ position: 'absolute', width: 36, height: 36, border: `4px solid ${g}`, ...s }} />
        ))}
        {state === 'scanning' && (
          <div style={{ position: 'absolute', left: 0, width: '100%', top: `${lineY}%`, height: 3, background: `linear-gradient(90deg, transparent, ${g}, transparent)` }} />
        )}
      </div>
      {/* header */}
      <div style={{ position: 'absolute', top: 0, left: 0, right: 0, padding: '58px 16px 30px', background: 'linear-gradient(180deg, rgba(0,0,0,.8), transparent)', color: '#fff', textAlign: 'center' }}>
        <div style={{ fontWeight: 700, fontSize: 19 }}>📸 ScanMark Scanner</div>
        <div style={{ fontSize: 11, color: '#aaa', marginTop: 4 }}>Point at the QR code. At the back of the room? Slide to zoom in.</div>
      </div>
      {/* status pill */}
      <div
        style={{
          position: 'absolute',
          top: 150,
          left: '50%',
          transform: 'translateX(-50%)',
          padding: '9px 18px',
          borderRadius: 30,
          border: `2px solid ${g}`,
          background: ok ? 'rgba(0,255,0,0.2)' : 'rgba(0,0,0,0.8)',
          color: g,
          fontSize: 12.5,
          fontWeight: 600,
          whiteSpace: 'nowrap',
        }}
      >
        {label}
      </div>
      <div style={{ position: 'absolute', bottom: 120, left: '50%', transform: 'translateX(-50%)', background: 'rgba(0,0,0,.6)', color: '#fff', fontSize: 11.5, padding: '9px 14px', borderRadius: 18, whiteSpace: 'nowrap' }}>
        💡 Hold steady and align QR code in the frame
      </div>
      <div style={{ position: 'absolute', bottom: 34, left: '50%', transform: 'translateX(-50%)', display: 'flex', gap: 12 }}>
        {['💡', '🎯', '🔢', '❌'].map((e) => (
          <div key={e} style={{ width: 46, height: 46, borderRadius: 23, background: 'rgba(255,255,255,.2)', display: 'grid', placeItems: 'center', fontSize: 18 }}>
            {e}
          </div>
        ))}
      </div>
    </div>
  );
};

/* ------------------------------------------------------------- the record */

export type Row = { name: string; matric: string; time: string; method: 'qr' | 'manual' };
export const ROWS: Row[] = [
  { name: 'Tunde Bakare', matric: '20210001', time: '10:15 AM', method: 'qr' },
  { name: 'Fatima Bello', matric: '20210002', time: '10:16 AM', method: 'qr' },
  { name: 'Chidi Nwosu', matric: '20210003', time: '10:16 AM', method: 'qr' },
  { name: 'Kemi Adeyemi', matric: '20210004', time: '10:16 AM', method: 'qr' },
  { name: 'Ibrahim Musa', matric: '20210005', time: '10:17 AM', method: 'qr' },
  { name: 'Zainab Lawal', matric: '20210006', time: '10:17 AM', method: 'qr' },
  { name: 'Segun Ogunleye', matric: '20210007', time: '10:17 AM', method: 'manual' },
  { name: 'Ngozi Eze', matric: '20210008', time: '10:18 AM', method: 'qr' },
  { name: 'Bola Ajayi', matric: '20210009', time: '10:18 AM', method: 'qr' },
  { name: 'Yusuf Danjuma', matric: '20210010', time: '10:18 AM', method: 'qr' },
  { name: 'Funmi Alade', matric: '20210011', time: '10:19 AM', method: 'qr' },
  { name: 'Emeka Obi', matric: '20210012', time: '10:19 AM', method: 'qr' },
  { name: 'Halima Sani', matric: '20210013', time: '10:19 AM', method: 'qr' },
  { name: 'Dayo Olatunji', matric: '20210014', time: '10:20 AM', method: 'qr' },
];
export const NEW_ROW: Row = { name: 'Adaeze Okafor', matric: '20210000', time: '10:21 AM', method: 'qr' };

const MethodPill: React.FC<{ m: Row['method'] }> = ({ m }) =>
  m === 'qr' ? (
    <span style={{ border: '1px solid rgba(0,0,0,.1)', borderRadius: 7, padding: '3px 8px', fontSize: 11, fontWeight: 600, background: '#fff' }}>
      <Icon g={FA.qrcode} size={10} /> QR scan
    </span>
  ) : (
    <span style={{ borderRadius: 7, padding: '3px 8px', fontSize: 11, fontWeight: 600, background: '#FFC107' }}>
      <Icon g={FA.keyboard} size={10} /> Manual code
    </span>
  );

/**
 * Per-session sheet (templates/session_attendance.html).
 *  rows:      how many of ROWS are shown (from the top, newest last)
 *  newRow:    0→1 the arriving student's row slides in and settles
 */
export const SessionSheet: React.FC<{
  width?: number;
  visibleRows?: number;
  rowsFrom?: number;
  newRow?: number;
  present?: number;
  highlight?: number;
  compact?: boolean; // hide matric/level so the sheet reads when shown small
}> = ({ width = 900, visibleRows = 6, rowsFrom = 8, newRow = 0, present = 14, highlight = 0, compact = false }) => {
  const pct = Math.round((present / 20) * 100);
  const cols = compact ? '40px 1.7fr 1fr 1.1fr' : '48px 1.6fr 1.1fr 0.6fr 0.9fr 1fr';
  const full = !compact;
  const rows = ROWS.slice(rowsFrom, rowsFrom + visibleRows);
  return (
    <div style={{ width, fontFamily: P, color: C.appText }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start' }}>
        <div>
          <div style={{ fontWeight: 700, fontSize: 28 }}>📄 Lecture on 27 Nov 2026</div>
          <div style={{ fontSize: 14, color: C.appMuted, marginTop: 4, display: 'flex', alignItems: 'center', gap: 8 }}>
            CSC301 — Operating Systems ·
            <span style={{ background: C.danger, color: '#fff', fontSize: 11, fontWeight: 600, padding: '2px 8px', borderRadius: 6 }}>
              <Icon g={FA.circle} size={7} /> Live
            </span>
          </div>
          <div style={{ fontSize: 13, color: C.appMuted, marginTop: 3 }}>
            <b style={{ color: C.green, fontWeight: 700 }}>{present} present</b> of 20 on the roster ({pct}%){full ? ' · times in Africa/Lagos' : ''}
          </div>
        </div>
        <div style={{ display: 'flex', gap: 8 }}>
          {full && (
            <div style={{ ...btn, height: 36, padding: '0 14px', background: '#6c757d', color: '#fff', fontSize: 13 }}>
              <Icon g={FA.arrowLeft} size={11} /> All classes
            </div>
          )}
          <div style={{ ...btn, height: 36, padding: '0 14px', background: '#0d6b36', color: '#fff', fontSize: 13 }}>
            <Icon g={FA.fileCsv} size={12} /> CSV
          </div>
        </div>
      </div>
      <div style={{ marginTop: 16, borderRadius: 8, overflow: 'hidden', background: 'rgba(255,255,255,.55)' }}>
        <div style={{ display: 'grid', gridTemplateColumns: cols, background: '#212529', color: 'rgba(255,255,255,.75)', fontSize: 10.5, fontWeight: 700, letterSpacing: '0.08em', padding: '12px 16px' }}>
          <div>#</div>
          <div>FULL NAME</div>
          {full && <div>MATRIC NO</div>}
          {full && <div>LEVEL</div>}
          <div>TIME MARKED</div>
          <div>METHOD</div>
        </div>
        {rows.map((r, i) => (
          <div
            key={r.matric}
            style={{
              display: 'grid',
              gridTemplateColumns: cols,
              padding: '0 16px',
              height: 46,
              alignItems: 'center',
              fontSize: 14,
              background: i % 2 ? 'transparent' : 'rgba(0,0,0,.035)',
              borderBottom: '1px solid rgba(0,0,0,.05)',
            }}
          >
            <div>{rowsFrom + i + 1}</div>
            <div>{r.name}</div>
            {full && <div>{r.matric}</div>}
            {full && <div>300L</div>}
            <div>{r.time}</div>
            <div>
              <MethodPill m={r.method} />
            </div>
          </div>
        ))}
        {newRow > 0 && (
          <div
            style={{
              display: 'grid',
              gridTemplateColumns: cols,
              padding: '0 16px',
              height: 46 * newRow,
              alignItems: 'center',
              fontSize: 14,
              overflow: 'hidden',
              background: `rgba(0,168,84,${0.16 * highlight + 0.03})`,
              boxShadow: highlight > 0 ? `inset 3px 0 0 ${C.greenLight}` : undefined,
              fontWeight: highlight > 0.5 ? 600 : 400,
            }}
          >
            <div>15</div>
            <div>{NEW_ROW.name}</div>
            {full && <div>{NEW_ROW.matric}</div>}
            {full && <div>300L</div>}
            <div>{NEW_ROW.time}</div>
            <div>
              <MethodPill m="qr" />
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
