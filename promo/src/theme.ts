import { Easing, interpolate } from 'remotion';

/**
 * ScanMark visual system.
 * Brand colours come straight from ScanMark/static/style.css (FUNAAB green +
 * gold). The film extends them with a deep "night campus" range for depth and
 * a warm paper range for the analogue register in the problem scene.
 */
export const C = {
  // brand (style.css)
  green: '#005A2B',
  greenMid: '#007a3d',
  greenLight: '#00a854',
  gold: '#FFD700',
  navbar: '#0a3d20',
  // film extensions
  night: '#020d07',
  night2: '#041a0e',
  forest: '#06281a',
  mint: '#7CF2B0',
  signal: '#2BE07A', // scan / success accent, a calmer cousin of the app's #00ff00
  white: '#F4F7F5',
  mute: 'rgba(244,247,245,0.58)',
  faint: 'rgba(244,247,245,0.14)',
  paper: '#EEEBE3',
  paperShade: '#DCD7CB',
  ink: '#1d2a33',
  inkSoft: 'rgba(29,42,51,0.55)',
  alarm: '#E5484D',
  // app surface colours (light theme)
  appBg: '#eef5f1',
  appText: '#18242f',
  appMuted: '#7a8a9a',
  danger: '#dc3545',
  scannerGreen: '#00ff00',
} as const;

export const F = {
  display: '"Inter Display", "Inter", system-ui, sans-serif',
  brand: '"Poppins", system-ui, sans-serif',
  mono: '"JetBrains Mono", ui-monospace, monospace',
} as const;

/** Signature easing: long, decisive deceleration. */
export const easeOut = Easing.bezier(0.16, 1, 0.3, 1);
export const easeInOut = Easing.bezier(0.65, 0, 0.35, 1);
export const easeIn = Easing.bezier(0.55, 0, 1, 0.45);
export const easeBack = Easing.bezier(0.34, 1.45, 0.64, 1);

/** 0→1 progress over [start, start+dur] with clamping and easing. */
export const prog = (frame: number, start: number, dur: number, ease = easeOut) =>
  interpolate(frame, [start, start + dur], [0, 1], {
    extrapolateLeft: 'clamp',
    extrapolateRight: 'clamp',
    easing: ease,
  });

/** Linear map with clamping. */
export const lerp = (p: number, a: number, b: number) => a + (b - a) * p;

export const clamp01 = (v: number) => Math.max(0, Math.min(1, v));

/** In/out envelope: fades up over `inDur` from `start`, down over `outDur` ending at `end`. */
export const window = (frame: number, start: number, end: number, inDur = 10, outDur = 10) =>
  Math.min(prog(frame, start, inDur), 1 - prog(frame, end - outDur, outDur, easeInOut));

/** Deterministic pseudo-random in [0,1). */
export const rand = (seed: number) => {
  const x = Math.sin(seed * 12.9898 + 78.233) * 43758.5453;
  return x - Math.floor(x);
};
