import React, { useMemo } from 'react';
import QRCode from 'qrcode';
import { rand } from '../theme';
import geo from '../logo-geometry.json';

/**
 * ScanMark's real projector token has the shape  S{session}|{unix ts}|{16-hex HMAC}
 * (see app.py / the verify skill). These are illustrative values in that exact
 * format, so the QR on screen encodes what a real ScanMark QR encodes.
 */
export const TOKENS = [
  'S1|1795814602|3fa9c2e17b0d4a86',
  'S1|1795814617|b81e0c5d92a7f314',
  'S1|1795814632|07d4e9a1c35b62fe',
];

export const qrMatrix = (text: string): boolean[][] => {
  const q = QRCode.create(text, { errorCorrectionLevel: 'M' });
  const n = q.modules.size;
  const rows: boolean[][] = [];
  for (let y = 0; y < n; y++) {
    const r: boolean[] = [];
    for (let x = 0; x < n; x++) r.push(Boolean(q.modules.get(x, y)));
    rows.push(r);
  }
  return rows;
};

const isFinder = (x: number, y: number, n: number) =>
  (x < 7 && y < 7) || (x >= n - 7 && y < 7) || (x < 7 && y >= n - 7);

/**
 * A QR code drawn module by module.
 *  reveal:   0→1 modules arrive in a diagonal wave (finders first, then data)
 *  morphTo:  a second token; `morph` 0→1 flips modules over to it (the 15-second refresh)
 */
export const QR: React.FC<{
  text: string;
  size: number;
  reveal?: number;
  morphTo?: string;
  morph?: number;
  fg?: string;
  bg?: string;
  quiet?: number;
  radius?: number;
  style?: React.CSSProperties;
}> = ({ text, size, reveal = 1, morphTo, morph = 0, fg = '#000', bg = '#fff', quiet = 2, radius = 0, style }) => {
  const a = useMemo(() => qrMatrix(text), [text]);
  const b = useMemo(() => (morphTo ? qrMatrix(morphTo) : null), [morphTo]);
  const n = a.length;
  const total = n + quiet * 2;
  const cells: React.ReactNode[] = [];
  for (let y = 0; y < n; y++) {
    for (let x = 0; x < n; x++) {
      const finder = isFinder(x, y, n);
      // arrival order: finders lead, data follows a diagonal sweep with jitter
      const order = finder ? 0 : 0.15 + ((x + y) / (2 * n)) * 0.7 + rand(x * 31 + y) * 0.15;
      const local = Math.max(0, Math.min(1, (reveal - order * 0.85) / 0.15));
      if (local <= 0) continue;
      let on = a[y][x];
      let flipScale = 1;
      if (b && morph > 0 && !finder) {
        const t = Math.max(0, Math.min(1, (morph - rand(x * 7 + y * 13) * 0.6) / 0.4));
        if (a[y][x] !== b[y][x]) {
          // shrink the old module out, grow the new one in
          if (t < 0.5) flipScale = 1 - t * 2;
          else {
            on = b[y][x];
            flipScale = (t - 0.5) * 2;
          }
        }
      }
      if (!on) continue;
      const sc = local * flipScale;
      const inset = (1 - sc) / 2;
      cells.push(
        <rect
          key={`${x}-${y}`}
          x={x + quiet + inset}
          y={y + quiet + inset}
          width={sc + 0.02}
          height={sc + 0.02}
          fill={fg}
        />,
      );
    }
  }
  return (
    <svg
      width={size}
      height={size}
      viewBox={`0 0 ${total} ${total}`}
      shapeRendering="crispEdges"
      style={{ display: 'block', borderRadius: radius, background: bg, ...style }}
    >
      {cells}
    </svg>
  );
};

/* -------------------------------------------------------------------- logo */

const CHECK = geo.check as number[];
const segLen = (ax: number, ay: number, bx: number, by: number) => Math.hypot(bx - ax, by - ay);
const CHECK_LEN = segLen(CHECK[0], CHECK[1], CHECK[2], CHECK[3]) + segLen(CHECK[2], CHECK[3], CHECK[4], CHECK[5]);

/**
 * The ScanMark mark — a QR field with a checkmark struck through it — rebuilt
 * as vectors from static/logo.png (see tools/fit_logo.py), so it can be built
 * on screen and recoloured without losing fidelity.
 */
export const LogoMark: React.FC<{
  size: number;
  modules?: number; // 0→1 module build
  check?: number; // 0→1 stroke draw
  fg?: string;
  checkColor?: string;
  glow?: number;
  id?: string; // unique per instance on screen (SVG mask id)
  style?: React.CSSProperties;
}> = ({ size, modules = 1, check = 1, fg = '#fff', checkColor = '#fff', glow = 0, id = 'mark', style }) => {
  const [ox, oy] = geo.origin as number[];
  const m = (geo.size as number) / 21;
  const rects: React.ReactNode[] = [];
  (geo.grid as string[]).forEach((row, j) => {
    row.split('').forEach((ch, i) => {
      if (ch !== '#') return;
      const finder = isFinder(i, j, 21);
      const order = finder ? rand(i + j * 3) * 0.1 : 0.1 + (Math.hypot(i - 10, j - 10) / 14.2) * 0.75 + rand(i * 5 + j) * 0.1;
      const local = Math.max(0, Math.min(1, (modules - order * 0.8) / 0.2));
      if (local <= 0) return;
      const ease = 1 - Math.pow(1 - local, 3);
      const s = m * ease;
      rects.push(
        <rect
          key={`${i}-${j}`}
          x={ox + i * m + (m - s) / 2}
          y={oy + j * m + (m - s) / 2}
          width={s + 0.6}
          height={s + 0.6}
          fill={fg}
        />,
      );
    });
  });
  const d = `M${CHECK[0]} ${CHECK[1]} L${CHECK[2]} ${CHECK[3]} L${CHECK[4]} ${CHECK[5]}`;
  const dash = CHECK_LEN;
  const off = dash * (1 - check);
  const w = geo.width as number;
  const gap = geo.gap as number;
  // crop to the mark's own bounds (the PNG carries generous padding)
  const vb = `${ox - 8} ${oy - 30} ${geo.size + 60} ${geo.size + 40}`;
  const aspect = (geo.size + 40) / (geo.size + 60);
  return (
    <svg width={size} height={size * aspect} viewBox={vb} style={{ overflow: 'visible', ...style }}>
      <defs>
        <filter id={`${id}-glow`} x="-50%" y="-50%" width="200%" height="200%">
          <feGaussianBlur stdDeviation="14" />
        </filter>
      </defs>
      <mask id={`${id}-gap`} maskUnits="userSpaceOnUse" x={0} y={0} width={512} height={481}>
        <rect x={0} y={0} width={512} height={481} fill="#fff" />
        {check > 0 && (
          <path
            d={d}
            stroke="#000"
            strokeWidth={w + gap * 2}
            strokeLinecap="round"
            strokeLinejoin="round"
            fill="none"
            strokeDasharray={dash}
            strokeDashoffset={off}
          />
        )}
      </mask>
      <g mask={`url(#${id}-gap)`}>{rects}</g>
      {check > 0 && (
        <>
          {glow > 0 && (
            <path
              d={d}
              stroke={checkColor}
              strokeWidth={w}
              strokeLinecap="round"
              strokeLinejoin="round"
              fill="none"
              strokeDasharray={dash}
              strokeDashoffset={off}
              filter={`url(#${id}-glow)`}
              opacity={glow}
            />
          )}
          <path
            d={d}
            stroke={checkColor}
            strokeWidth={w}
            strokeLinecap="round"
            strokeLinejoin="round"
            fill="none"
            strokeDasharray={dash}
            strokeDashoffset={off}
          />
        </>
      )}
    </svg>
  );
};

/** The navbar wordmark exactly as the app sets it: "Scan" white/ink, "Mark" gold, Poppins 800. */
export const Wordmark: React.FC<{ size: number; scanColor?: string; markColor?: string; style?: React.CSSProperties }> = ({
  size,
  scanColor = '#fff',
  markColor = '#FFD700',
  style,
}) => (
  <span style={{ fontFamily: '"Poppins", sans-serif', fontWeight: 800, fontSize: size, letterSpacing: '-0.02em', ...style }}>
    <span style={{ color: scanColor }}>Scan</span>
    <span style={{ color: markColor }}>Mark</span>
  </span>
);
