import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import { Backdrop, Eyebrow, MaskWords, useLayout } from '../components/core';
import { C, F, easeIn, easeInOut, easeOut, lerp, prog, rand } from '../theme';

/** Shared with S3: where the loose "modules" sit between the two scenes. */
export const chaosPos = (i: number, cx: number, cy: number, spread: number) => {
  const a = rand(i * 3.1) * Math.PI * 2;
  const r = (0.25 + rand(i * 7.7) * 0.75) * spread;
  return { x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r * 0.62, rot: (rand(i * 1.3) - 0.5) * 140 };
};
export const CHAOS_COUNT = 120;

/* ---------------------------------------------------------------- pieces */

/** A loop-y line that reads as handwriting without pretending to be words. */
const scribble = (seed: number, len: number, amp: number) => {
  const k = 1.4 + rand(seed) * 0.9;
  const steps = 80;
  const loops = 5 + Math.floor(rand(seed + 1) * 5);
  let d = '';
  for (let s = 0; s <= steps; s++) {
    const t = (s / steps) * loops * Math.PI * 2;
    const x = (t / (loops * Math.PI * 2)) * len - k * Math.sin(t) * (len / (loops * 7));
    const y = -k * Math.cos(t) * amp * (0.6 + 0.4 * Math.sin(t * 0.37 + seed)) + Math.sin(t * 0.2 + seed) * amp * 0.4;
    d += `${s ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`;
  }
  return d;
};

const Register: React.FC<{ fill: number }> = ({ fill }) => {
  const W = 640;
  const H = 820;
  const rowH = 38;
  const top = 168;
  const rows = 16;
  const cols = [0, 58, 330, 500, W];
  return (
    <div
      style={{
        width: W,
        height: H,
        background: `linear-gradient(170deg, ${C.paper} 0%, #e6e2d7 100%)`,
        borderRadius: 4,
        boxShadow: '0 50px 90px rgba(0,0,0,0.55), 0 2px 0 rgba(255,255,255,0.5) inset',
        position: 'relative',
        overflow: 'hidden',
        fontFamily: F.mono,
        color: C.ink,
      }}
    >
      <div style={{ position: 'absolute', left: 40, top: 40, fontWeight: 800, fontSize: 22, letterSpacing: '0.14em' }}>ATTENDANCE REGISTER</div>
      <div style={{ position: 'absolute', left: 40, top: 78, fontWeight: 500, fontSize: 15, color: C.inkSoft, letterSpacing: '0.06em' }}>
        COURSE: CSC 301 &nbsp;·&nbsp; DATE: ______
      </div>
      <svg width={W} height={H} style={{ position: 'absolute', inset: 0 }}>
        {/* header row */}
        <rect x={0} y={top - rowH} width={W} height={rowH} fill="rgba(29,42,51,0.07)" />
        {['S/N', 'NAME', 'MATRIC NO.', 'SIGN'].map((t, i) => (
          <text key={t} x={cols[i] + 14} y={top - 13} fontSize={13} fontWeight={700} fill={C.ink} fontFamily="JetBrains Mono" letterSpacing="1">
            {t}
          </text>
        ))}
        {Array.from({ length: rows + 1 }).map((_, r) => (
          <line key={r} x1={0} x2={W} y1={top + r * rowH} y2={top + r * rowH} stroke="rgba(29,42,51,0.22)" />
        ))}
        {cols.slice(1, -1).map((x) => (
          <line key={x} x1={x} x2={x} y1={top - rowH} y2={top + rows * rowH} stroke="rgba(29,42,51,0.22)" />
        ))}
        <line x1={0} x2={W} y1={top - rowH} y2={top - rowH} stroke="rgba(29,42,51,0.3)" />
        {Array.from({ length: rows }).map((_, r) => {
          const p = Math.max(0, Math.min(1, fill * rows - r));
          if (p <= 0) return null;
          const y = top + r * rowH + rowH * 0.58;
          const ink = r % 5 === 3 ? '#23408e' : '#1f2a44';
          const nameLen = 150 + rand(r) * 100;
          return (
            <g key={r} stroke={ink} fill="none" strokeLinecap="round" strokeLinejoin="round">
              <text x={22} y={y + 5} fontSize={14} fill={C.inkSoft} stroke="none" fontFamily="JetBrains Mono">
                {r + 1}
              </text>
              {[
                [cols[1] + 16, nameLen, 6, 1.6],
                [cols[2] + 16, 120, 4, 1.4],
                [cols[3] + 18, 80 + rand(r + 9) * 30, 7, 1.8],
              ].map(([x, len, amp, sw], k) => {
                const seg = Math.max(0, Math.min(1, p * 3 - k));
                const path = scribble(r * 11 + k * 3, len, amp);
                return (
                  <path
                    key={k}
                    d={path}
                    transform={`translate(${x} ${y})`}
                    strokeWidth={sw}
                    pathLength={1}
                    strokeDasharray={1}
                    strokeDashoffset={1 - seg}
                  />
                );
              })}
              {r === 5 && p >= 1 && (
                <line x1={cols[1] + 10} x2={cols[3] - 10} y1={y - 2} y2={y + 1} stroke="#b0303a" strokeWidth={2.4} />
              )}
            </g>
          );
        })}
      </svg>
    </div>
  );
};

const Seats: React.FC<{ w: number; h: number; litUpTo: number; dim: number }> = ({ w, h, litUpTo, dim }) => {
  const cols = 10;
  const rows = 6;
  const cw = w / cols;
  const rh = h / rows;
  return (
    <svg width={w} height={h} style={{ position: 'absolute', left: 0, top: 0, opacity: dim }}>
      {Array.from({ length: rows }).map((_, r) =>
        Array.from({ length: cols }).map((__, c) => {
          const x = c * cw + cw * 0.18;
          const y = r * rh + rh * 0.2;
          // the register travels right→left, row by row (boustrophedon)
          const order = (r * cols + (r % 2 ? c : cols - 1 - c)) / (rows * cols);
          const lit = litUpTo > order;
          return (
            <g key={`${r}-${c}`}>
              <rect x={x} y={y} width={cw * 0.64} height={rh * 0.18} rx={4} fill="rgba(244,247,245,0.10)" />
              <circle
                cx={x + cw * 0.32}
                cy={y + rh * 0.5}
                r={rh * 0.15}
                fill={lit ? 'rgba(255,215,0,0.55)' : 'rgba(244,247,245,0.16)'}
              />
            </g>
          );
        }),
      )}
    </svg>
  );
};

const CallTag: React.FC<{ text: string; reply?: string; p: number; x: number; y: number }> = ({ text, reply, p, x, y }) => {
  const r = Math.max(0, Math.min(1, (p - 0.45) / 0.3));
  return (
    <div style={{ position: 'absolute', left: x, top: y, opacity: Math.min(1, p * 3) * (p > 0.92 ? (1 - p) / 0.08 : 1) }}>
      <div
        style={{
          transform: `translateY(${(1 - Math.min(1, p * 3)) * 16}px)`,
          padding: '10px 18px',
          borderRadius: 30,
          background: 'rgba(8,20,13,0.82)',
          border: '1px solid rgba(244,247,245,0.18)',
          fontFamily: F.mono,
          fontWeight: 700,
          fontSize: 22,
          color: C.white,
          whiteSpace: 'nowrap',
          backdropFilter: 'blur(6px)',
          display: 'flex',
          alignItems: 'center',
          gap: 10,
        }}
      >
        <span style={{ width: 9, height: 9, borderRadius: 5, background: C.alarm }} />
        {text}
      </div>
      {reply && (
        <div style={{ marginTop: 8, marginLeft: 28, fontFamily: F.mono, fontSize: 19, color: C.mint, opacity: r }}>{reply}</div>
      )}
    </div>
  );
};

/** Lecture time being eaten by roll call: a ring, two arcs, a sweeping hand. */
const TimeRing: React.FC<{ p: number; eat: number; size: number }> = ({ p, eat, size }) => {
  const r = size / 2 - 30;
  const circ = 2 * Math.PI * r;
  const lost = 0.06 + eat * 0.34;
  const hand = -90 + (lost * 360);
  return (
    <div style={{ width: size, height: size, position: 'relative', opacity: p, transform: `scale(${0.85 + 0.15 * p})` }}>
      <svg width={size} height={size} style={{ transform: 'rotate(-90deg)' }}>
        <circle cx={size / 2} cy={size / 2} r={r} stroke="rgba(244,247,245,0.08)" strokeWidth={28} fill="none" />
        {/* ticks */}
        {Array.from({ length: 60 }).map((_, i) => {
          const a = (i / 60) * Math.PI * 2;
          const r1 = r + 30;
          const r2 = r + (i % 5 === 0 ? 46 : 38);
          return (
            <line
              key={i}
              x1={size / 2 + Math.cos(a) * r1}
              y1={size / 2 + Math.sin(a) * r1}
              x2={size / 2 + Math.cos(a) * r2}
              y2={size / 2 + Math.sin(a) * r2}
              stroke="rgba(244,247,245,0.25)"
              strokeWidth={i % 5 === 0 ? 3 : 1.5}
              opacity={Math.min(1, p * 2)}
            />
          );
        })}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={C.greenLight}
          strokeWidth={28}
          fill="none"
          strokeDasharray={`${circ * (1 - lost) * p} ${circ}`}
          strokeDashoffset={-circ * lost}
        />
        <circle
          cx={size / 2}
          cy={size / 2}
          r={r}
          stroke={C.alarm}
          strokeWidth={28}
          fill="none"
          strokeDasharray={`${circ * lost * p} ${circ}`}
        />
      </svg>
      <div
        style={{
          position: 'absolute',
          left: size / 2 - 3,
          top: size / 2 - r + 30,
          width: 6,
          height: r - 30,
          background: C.white,
          borderRadius: 3,
          transformOrigin: '50% 100%',
          transform: `rotate(${hand + 90}deg)`,
          opacity: p,
        }}
      />
      <div style={{ position: 'absolute', left: size / 2 - 12, top: size / 2 - 12, width: 24, height: 24, borderRadius: 12, background: C.white, opacity: p }} />
      <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'flex-end', paddingBottom: size * 0.2 }}>
        <div style={{ fontFamily: F.mono, fontWeight: 700, fontSize: 19, letterSpacing: '0.2em', color: C.alarm, opacity: prog(eat, 0.2, 0.3) }}>
          ROLL CALL
        </div>
      </div>
      <div style={{ position: 'absolute', inset: 0, display: 'flex', flexDirection: 'column', alignItems: 'center', paddingTop: size * 0.22 }}>
        <div style={{ fontFamily: F.mono, fontWeight: 700, fontSize: 19, letterSpacing: '0.2em', color: C.greenLight, opacity: p }}>LECTURE</div>
      </div>
    </div>
  );
};

/* ------------------------------------------------------------------ scene */

/**
 * 0:04–0:10  THE PROBLEM
 * A register travels the room, names are called, and a clock shows lecture
 * time being spent on roll call. Ends by shattering into loose squares — the
 * raw material ScanMark will organise.
 */
export const S2Problem: React.FC = () => {
  const raw = useCurrentFrame();
  const f = raw - 6; // scene clock starts at film frame 120
  const fadeIn = prog(raw, 0, 8, easeOut);
  const { vertical, w, h } = useLayout();

  const stageX = vertical ? w / 2 : 1370;
  const stageY = vertical ? 1180 : 560;
  const seatW = vertical ? 940 : 860;
  const seatH = vertical ? 620 : 560;

  // register enters, travels, leaves
  const enter = prog(f, 0, 18, easeOut);
  const travel = prog(f, 8, 92, easeInOut);
  const leave = prog(f, 88, 22, easeIn);
  const sheetX = stageX + lerp(travel, seatW * 0.34, -seatW * 0.3) - leave * 900;
  const sheetY = stageY + lerp(enter, 700, 0) + Math.sin(f / 9) * 6 + leave * 120;
  const sheetRot = -9 + Math.sin(f / 14) * 3 - leave * 18;

  // beat C: the ring
  const ringIn = prog(f, 92, 24, easeOut);
  const eat = prog(f, 104, 50, easeInOut);
  const shatter = prog(f, 158, 22, easeIn);

  const seatsDim = (1 - prog(f, 90, 30, easeInOut) * 0.75) * prog(f, 0, 12, easeOut);

  // headline beats
  const hSize = vertical ? 104 : 100;
  const hx = vertical ? 90 : 160;
  const hy = vertical ? 250 : 330;
  const beats: Array<[string, string, number, number]> = [
    ['REGISTERS', 'PASSED AROUND.', -5, 56],
    ['NAMES', 'CALLED OUT.', 58, 96],
    ['LECTURE TIME,', 'LOST.', 98, 160],
  ];

  const calls: Array<[string, string, number, number, number]> = [
    ['Adaeze Okafor?', '— here', 60, 0.18, 0.12],
    ['Tunde Bakare?', '— present', 66, 0.62, 0.32],
    ['Fatima Bello?', '', 74, 0.08, 0.6],
    ['Chidi Nwosu?', '— here, sir', 80, 0.55, 0.78],
  ];

  const ringSize = vertical ? 640 : 560;

  return (
    <AbsoluteFill style={{ opacity: fadeIn }}>
      <Backdrop glow="rgba(255,215,0,0.06)" glowX={65} glowY={50} />
      {/* stage */}
      <div
        style={{
          position: 'absolute',
          left: stageX - seatW / 2,
          top: stageY - seatH / 2,
          width: seatW,
          height: seatH,
          transform: `perspective(1800px) rotateX(${38 - ringIn * 8}deg) scale(${1 - ringIn * 0.08})`,
          filter: `blur(${ringIn * 6}px)`,
        }}
      >
        <Seats w={seatW} h={seatH} litUpTo={travel * 1.05} dim={seatsDim} />
      </div>

      {/* the register */}
      <div
        style={{
          position: 'absolute',
          left: sheetX - 320,
          top: sheetY - 410,
          transform: `perspective(1600px) rotateX(18deg) rotateZ(${sheetRot}deg) scale(${vertical ? 0.62 : 0.58})`,
          opacity: 1 - leave,
          filter: `blur(${leave * 10}px)`,
        }}
      >
        <Register fill={prog(f, 4, 96, (t) => t)} />
      </div>

      {/* names being called */}
      {calls.map(([t, r, at, fx, fy], i) => {
        const p = Math.max(0, Math.min(1, (f - at) / 40));
        if (p <= 0 || p >= 1) return null;
        return <CallTag key={i} text={t} reply={r || undefined} p={p} x={stageX - seatW / 2 + fx * seatW} y={stageY - seatH / 2 + fy * seatH} />;
      })}

      {/* lecture time ring */}
      <div
        style={{
          position: 'absolute',
          left: stageX - ringSize / 2,
          top: stageY - ringSize / 2,
          transform: `scale(${1 - shatter * 0.6}) rotate(${shatter * 40}deg)`,
          opacity: 1 - shatter,
        }}
      >
        <TimeRing p={ringIn} eat={eat} size={ringSize} />
      </div>

      {/* shatter into loose modules (picked up by S3) */}
      {shatter > 0 &&
        Array.from({ length: CHAOS_COUNT }).map((_, i) => {
          const target = chaosPos(i, w / 2, h / 2, vertical ? 620 : 820);
          const p = easeOut(shatter);
          const x = lerp(p, stageX, target.x);
          const y = lerp(p, stageY, target.y);
          const s = 14 + rand(i * 5) * 10;
          return (
            <div
              key={i}
              style={{
                position: 'absolute',
                left: x - s / 2,
                top: y - s / 2,
                width: s,
                height: s,
                background: i % 9 === 0 ? C.gold : C.white,
                opacity: 0.85 * p,
                transform: `rotate(${target.rot * p}deg)`,
              }}
            />
          );
        })}

      {/* headline */}
      <div style={{ position: 'absolute', left: hx, top: hy - 70 }}>
        <Eyebrow p={prog(f, -6, 14) * (1 - prog(f, 150, 14))} color={C.alarm}>
          The old way
        </Eyebrow>
      </div>
      {beats.map(([a, b, start, end], i) => {
        const out = prog(f, end - 10, 14, easeInOut);
        if (f < start - 2 || out >= 1) return null;
        return (
          <div key={i} style={{ position: 'absolute', left: hx, top: hy }}>
            <MaskWords text={a} start={start} size={hSize} out={out} stagger={3} />
            <MaskWords text={b} start={start + 5} size={hSize} out={out} stagger={3} color={i === 2 ? C.alarm : C.white} />
          </div>
        );
      })}
    </AbsoluteFill>
  );
};
