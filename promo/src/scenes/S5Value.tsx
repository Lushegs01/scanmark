import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import { FA, Icon, SessionSheet } from '../components/AppUI';
import { Backdrop, BlueprintGrid, Eyebrow, MaskWords, useLayout } from '../components/core';
import { QR, TOKENS } from '../components/QR';
import { C, F, easeIn, easeInOut, easeOut, prog, rand } from '../theme';

const BEATS = [
  {
    at: -4,
    end: 76,
    who: 'For lecturers',
    lines: ['LESS', 'ADMINISTRATIVE', 'FRICTION.'],
    sub: 'No sheet to pass round, collect or retype.',
  },
  {
    at: 76,
    end: 146,
    who: 'For students',
    lines: ['FASTER', 'ATTENDANCE', 'CAPTURE.'],
    sub: 'Every student checks in from their own phone.',
  },
  {
    at: 146,
    end: 226,
    who: 'For the institution',
    lines: ['BETTER', 'ATTENDANCE', 'RECORDS.'],
    sub: 'Timestamped, per session, ready to export.',
  },
];

const Glass: React.FC<{ children: React.ReactNode; w: number; h: number; style?: React.CSSProperties }> = ({ children, w, h, style }) => (
  <div
    style={{
      width: w,
      height: h,
      borderRadius: 28,
      background: 'linear-gradient(160deg, rgba(255,255,255,0.09), rgba(255,255,255,0.025))',
      border: '1px solid rgba(255,255,255,0.12)',
      boxShadow: '0 50px 120px rgba(0,0,0,0.5)',
      position: 'relative',
      overflow: 'hidden',
      ...style,
    }}
  >
    {children}
  </div>
);

/* ------------------------------------------------------------ vignettes */

/** 1 · the register fills itself in; the lecturer just downloads it. */
const V1: React.FC<{ t: number }> = ({ t }) => {
  const rows = Math.min(6, Math.floor(prog(t, 4, 30, (x) => x) * 7));
  const csv = prog(t, 40, 10, easeOut);
  const toast = prog(t, 46, 12, easeOut);
  return (
    <Glass w={760} h={560}>
      <div style={{ position: 'absolute', left: 30, top: 30, width: 700 / 0.8, transform: 'scale(0.8)', transformOrigin: '0 0' }}>
        <div style={{ background: 'linear-gradient(145deg, #ecf7f0 0%, #e8f3f8 55%, #eff0f8 100%)', borderRadius: 18, padding: '26px 26px 18px' }}>
          <SessionSheet width={823} visibleRows={rows} rowsFrom={0} present={14} compact />
          <div style={{ height: (6 - rows) * 46 }} />
        </div>
      </div>
      {/* CSV click */}
      <div
        style={{
          position: 'absolute',
          right: 44,
          top: 50,
          width: 58,
          height: 30,
          borderRadius: 10,
          border: `2px solid rgba(255,215,0,${csv * (1 - toast)})`,
          transform: `scale(${1 + Math.sin(csv * Math.PI) * 0.25})`,
        }}
      />
      <div
        style={{
          position: 'absolute',
          left: '50%',
          bottom: 34,
          transform: `translate(-50%, ${(1 - toast) * 30}px)`,
          opacity: toast,
          display: 'flex',
          alignItems: 'center',
          gap: 12,
          padding: '14px 22px',
          borderRadius: 16,
          background: '#0c2016',
          border: '1px solid rgba(0,168,84,0.5)',
          fontFamily: F.display,
          fontWeight: 600,
          fontSize: 22,
          color: C.white,
          whiteSpace: 'nowrap',
          boxShadow: '0 20px 40px rgba(0,0,0,.4)',
        }}
      >
        <Icon g={FA.fileCsv} size={22} color={C.greenLight} /> Session register · CSV
        <Icon g={FA.download} size={16} color={C.gold} />
      </div>
    </Glass>
  );
};

/** 2 · one code at the front, the whole room checks in at once. */
const V2: React.FC<{ t: number }> = ({ t }) => {
  const cols = 9;
  const rows = 5;
  const qr = prog(t, 0, 16, easeOut);
  return (
    <Glass w={760} h={560}>
      <div style={{ position: 'absolute', left: 380 - 54, top: 40, opacity: qr, transform: `scale(${0.8 + 0.2 * qr})` }}>
        <div style={{ padding: 8, background: '#fff', borderRadius: 12, boxShadow: '0 0 40px rgba(43,224,122,0.35)' }}>
          <QR text={TOKENS[2]} size={92} quiet={1} />
        </div>
      </div>
      <div style={{ position: 'absolute', left: 0, right: 0, top: 168, textAlign: 'center', fontFamily: F.mono, fontWeight: 700, fontSize: 14, letterSpacing: '0.24em', color: C.mute, opacity: qr }}>
        FRONT OF THE ROOM
      </div>
      {/* waves from the QR */}
      <svg width={760} height={560} style={{ position: 'absolute', inset: 0 }}>
        {[0, 1, 2].map((k) => {
          const p = ((t - 8 - k * 9) % 36) / 36;
          if (t < 8 + k * 9) return null;
          return <circle key={k} cx={380} cy={86} r={60 + p * 420} fill="none" stroke={C.signal} strokeWidth={1.5} opacity={(1 - p) * 0.35} />;
        })}
      </svg>
      {Array.from({ length: rows }).map((_, r) =>
        Array.from({ length: cols }).map((__, c) => {
          const at = 14 + rand(r * 17 + c * 5) * 26 + r * 1.5;
          const p = prog(t, at, 10, easeOut);
          const x = 70 + c * 70;
          const y = 228 + r * 62;
          return (
            <div key={`${r}-${c}`} style={{ position: 'absolute', left: x, top: y, width: 50, height: 44 }}>
              <div
                style={{
                  position: 'absolute',
                  inset: 0,
                  borderRadius: 12,
                  background: p > 0 ? `rgba(43,224,122,${0.16 + 0.7 * p})` : 'rgba(255,255,255,0.06)',
                  border: `1.5px solid ${p > 0 ? C.signal : 'rgba(255,255,255,0.14)'}`,
                  display: 'grid',
                  placeItems: 'center',
                  transform: `scale(${1 + Math.sin(p * Math.PI) * 0.18})`,
                }}
              >
                {p > 0.3 ? <Icon g={FA.check} size={17} color="#04160c" /> : <Icon g={FA.mobile} size={16} color="rgba(255,255,255,0.35)" />}
              </div>
            </div>
          );
        }),
      )}
    </Glass>
  );
};

/** 3 · a record with every field a registry needs, and somewhere to take it. */
const V3: React.FC<{ t: number }> = ({ t }) => {
  const fields: Array<[string, string, string]> = [
    [FA.userTie, 'Student', 'Adaeze Okafor · 20210000'],
    [FA.layers, 'Class', 'CSC301 · Lecture, 27 Nov 2026'],
    [FA.clock, 'Time marked', '10:21 AM'],
    [FA.qrcode, 'Method', 'QR scan'],
  ];
  const bars = [0.62, 0.74, 0.7, 0.81, 0.68, 0.77, 0.85, 0.75];
  const chips = ['Per-session CSV', 'Course analytics', 'Audit log', 'HOD · Dean · DAP views'];
  return (
    <Glass w={760} h={560}>
      <div style={{ position: 'absolute', left: 40, top: 36, fontFamily: F.mono, fontWeight: 700, fontSize: 15, letterSpacing: '0.22em', color: C.mute }}>
        ATTENDANCE RECORD
      </div>
      <div style={{ position: 'absolute', left: 40, top: 76, width: 390, display: 'grid', gap: 16 }}>
        {fields.map(([g, k, v], i) => {
          const p = prog(t, 4 + i * 6, 14, easeOut);
          return (
            <div key={k} style={{ opacity: p, transform: `translateX(${(1 - p) * -20}px)`, display: 'flex', gap: 14, alignItems: 'center' }}>
              <div style={{ width: 42, height: 42, borderRadius: 12, background: 'rgba(0,168,84,0.16)', display: 'grid', placeItems: 'center' }}>
                <Icon g={g} size={17} color={C.greenLight} />
              </div>
              <div>
                <div style={{ fontFamily: F.mono, fontSize: 13, fontWeight: 700, letterSpacing: '0.14em', color: C.mute, textTransform: 'uppercase' }}>{k}</div>
                <div style={{ fontFamily: '"Poppins"', fontWeight: 600, fontSize: 20, color: C.white }}>{v}</div>
              </div>
            </div>
          );
        })}
      </div>
      {/* sessions over the term — shape only, no figures */}
      <div style={{ position: 'absolute', right: 40, top: 76, width: 260, height: 254, borderRadius: 18, background: 'rgba(0,0,0,0.25)', border: '1px solid rgba(255,255,255,0.08)', padding: 18, boxSizing: 'border-box' }}>
        <div style={{ fontFamily: F.mono, fontWeight: 700, fontSize: 12, letterSpacing: '0.18em', color: C.mute }}>BY SESSION</div>
        <div style={{ position: 'absolute', left: 18, right: 18, bottom: 18, height: 170, display: 'flex', alignItems: 'flex-end', gap: 9 }}>
          {bars.map((b, i) => {
            const p = prog(t, 10 + i * 3, 18, easeOut);
            return (
              <div
                key={i}
                style={{
                  flex: 1,
                  height: `${b * 100 * p}%`,
                  borderRadius: '6px 6px 2px 2px',
                  background: i === bars.length - 1 ? `linear-gradient(180deg, ${C.gold}, #b89a00)` : `linear-gradient(180deg, ${C.greenLight}, ${C.green})`,
                }}
              />
            );
          })}
        </div>
      </div>
      <div style={{ position: 'absolute', left: 40, right: 40, bottom: 38, display: 'flex', flexWrap: 'wrap', gap: 12 }}>
        {chips.map((c, i) => {
          const p = prog(t, 26 + i * 5, 12, easeOut);
          return (
            <div
              key={c}
              style={{
                opacity: p,
                transform: `translateY(${(1 - p) * 14}px)`,
                padding: '10px 18px',
                borderRadius: 30,
                border: '1px solid rgba(255,215,0,0.35)',
                background: 'rgba(255,215,0,0.06)',
                fontFamily: F.display,
                fontWeight: 600,
                fontSize: 19,
                color: C.white,
              }}
            >
              {c}
            </div>
          );
        })}
      </div>
    </Glass>
  );
};

/* ------------------------------------------------------------------ scene */

/**
 * 0:26–0:33.4  THE VALUE
 * Three parallel promises, each owned by a different audience and each
 * backed by something the product actually does.
 */
export const S5Value: React.FC = () => {
  const raw = useCurrentFrame();
  const f = raw - 12; // scene clock starts at film frame 780
  const fadeIn = prog(raw, 0, 14, easeInOut);
  const { vertical, w } = useLayout();
  const V = [V1, V2, V3];
  const size = vertical ? 112 : 104;
  const hx = vertical ? 90 : 150;
  const hy = vertical ? 270 : 300;
  const exit = prog(f, 212, 10, easeIn);

  return (
    <AbsoluteFill style={{ opacity: Math.min(fadeIn, 1 - exit) }}>
      <Backdrop glow="rgba(0,168,84,0.14)" glowX={vertical ? 50 : 72} glowY={vertical ? 68 : 50} />
      <BlueprintGrid opacity={0.04} offset={f * 0.4} />

      {BEATS.map((b, i) => {
        const out = i < 2 ? prog(f, b.end - 10, 12, easeInOut) : 0;
        if (f < b.at - 2 || out >= 1) return null;
        const t = f - b.at;
        const Vig = V[i];
        const vin = prog(f, b.at, 20, easeOut);
        return (
          <React.Fragment key={i}>
            <div style={{ position: 'absolute', left: hx, top: hy - 64 }}>
              <Eyebrow p={prog(f, b.at, 14) * (1 - out)} size={vertical ? 24 : 21}>
                {b.who}
              </Eyebrow>
            </div>
            <div style={{ position: 'absolute', left: hx, top: hy }}>
              {b.lines.map((l, k) => (
                <MaskWords key={k} text={l} start={b.at + 2 + k * 4} size={size} out={out} color={k === 0 ? C.gold : C.white} />
              ))}
              <div
                style={{
                  marginTop: 26,
                  fontFamily: F.display,
                  fontWeight: 500,
                  fontSize: vertical ? 34 : 31,
                  color: C.mute,
                  opacity: prog(f, b.at + 14, 14) * (1 - out),
                  transform: `translateY(${(1 - prog(f, b.at + 14, 18, easeOut)) * 14}px)`,
                  maxWidth: vertical ? 900 : 760,
                }}
              >
                {b.sub}
              </div>
            </div>
            <div
              style={{
                position: 'absolute',
                left: vertical ? w / 2 - 380 * 1.18 : 1080,
                top: vertical ? 1010 : 262,
                transform: `perspective(2000px) rotateY(${(1 - vin) * -18 + out * 14}deg) translateY(${(1 - vin) * 50 - out * 40}px) scale(${vertical ? 1.18 : 1})`,
                transformOrigin: vertical ? '0 0' : '50% 50%',
                opacity: vin * (1 - out),
              }}
            >
              <Vig t={t} />
            </div>
          </React.Fragment>
        );
      })}
    </AbsoluteFill>
  );
};
