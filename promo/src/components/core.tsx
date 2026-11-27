import React, { createContext, useContext } from 'react';
import { AbsoluteFill, useCurrentFrame, useVideoConfig } from 'remotion';
import { C, F, easeOut, prog, rand } from '../theme';

/* ------------------------------------------------------------------ layout */

export type Layout = { w: number; h: number; vertical: boolean; s: number };
const LayoutCtx = createContext<Layout>({ w: 1920, h: 1080, vertical: false, s: 1 });
export const LayoutProvider: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  const { width, height } = useVideoConfig();
  const vertical = height > width;
  // s: a uniform scale so a design built on a 1920-wide stage keeps its proportions.
  const s = vertical ? width / 1080 : width / 1920;
  return <LayoutCtx.Provider value={{ w: width, h: height, vertical, s }}>{children}</LayoutCtx.Provider>;
};
export const useLayout = () => useContext(LayoutCtx);

/* ---------------------------------------------------------------- backdrop */

/** Static film grain, rendered once as an SVG turbulence tile. */
export const Grain: React.FC<{ opacity?: number }> = ({ opacity = 0.07 }) => {
  const frame = useCurrentFrame();
  // Shift the tile every other frame: grain that lives, but never strobes.
  const o = Math.floor(frame / 2) % 4;
  const dx = [0, 37, 71, 13][o];
  const dy = [0, 53, 19, 89][o];
  return (
    <AbsoluteFill style={{ pointerEvents: 'none', opacity, mixBlendMode: 'overlay' }}>
      <svg width="100%" height="100%">
        <filter id="grain">
          <feTurbulence type="fractalNoise" baseFrequency="0.85" numOctaves="2" seed={o} stitchTiles="stitch" />
          <feColorMatrix type="saturate" values="0" />
        </filter>
        <rect x={-dx} y={-dy} width="120%" height="120%" filter="url(#grain)" />
      </svg>
    </AbsoluteFill>
  );
};

/** Night-campus backdrop: layered radial light, slow drift, vignette. */
export const Backdrop: React.FC<{
  tint?: string;
  glow?: string;
  glowX?: number;
  glowY?: number;
  glowSize?: number;
  dim?: number;
}> = ({ tint = C.night, glow = 'rgba(0,168,84,0.22)', glowX = 50, glowY = 42, glowSize = 70, dim = 0.55 }) => {
  const frame = useCurrentFrame();
  const drift = Math.sin(frame / 90) * 3;
  return (
    <AbsoluteFill style={{ background: tint }}>
      <AbsoluteFill
        style={{
          background: `radial-gradient(${glowSize}% ${glowSize * 0.9}% at ${glowX + drift}% ${glowY - drift / 2}%, ${glow} 0%, transparent 70%)`,
        }}
      />
      <AbsoluteFill
        style={{
          background: `radial-gradient(45% 40% at ${82 - drift}% ${88 + drift}%, rgba(255,215,0,0.06) 0%, transparent 70%)`,
        }}
      />
      <AbsoluteFill
        style={{ background: `radial-gradient(120% 100% at 50% 50%, transparent 45%, rgba(0,0,0,${dim}) 100%)` }}
      />
    </AbsoluteFill>
  );
};

/** A faint engineering grid: the "organised" world ScanMark brings. */
export const BlueprintGrid: React.FC<{ opacity?: number; size?: number; offset?: number }> = ({
  opacity = 0.06,
  size = 64,
  offset = 0,
}) => (
  <AbsoluteFill
    style={{
      opacity,
      backgroundImage: `linear-gradient(${C.white} 1px, transparent 1px), linear-gradient(90deg, ${C.white} 1px, transparent 1px)`,
      backgroundSize: `${size}px ${size}px`,
      backgroundPosition: `${offset}px ${offset}px`,
      maskImage: 'radial-gradient(70% 70% at 50% 50%, black 30%, transparent 100%)',
      WebkitMaskImage: 'radial-gradient(70% 70% at 50% 50%, black 30%, transparent 100%)',
    }}
  />
);

/* -------------------------------------------------------------- typography */

/**
 * Word-by-word masked reveal: each word rises out of its own clipping box.
 * `out` (0→1) lifts the words away through the top of the same mask.
 */
export const MaskWords: React.FC<{
  text: string;
  start: number;
  stagger?: number;
  dur?: number;
  size: number;
  weight?: number;
  color?: string;
  font?: string;
  tracking?: string;
  lineHeight?: number;
  out?: number;
  outStagger?: number;
  colorFor?: (word: string, i: number) => string | undefined;
  style?: React.CSSProperties;
  align?: 'left' | 'center' | 'right';
}> = ({
  text,
  start,
  stagger = 3,
  dur = 22,
  size,
  weight = 900,
  color = C.white,
  font = F.display,
  tracking = '-0.035em',
  lineHeight = 0.98,
  out = 0,
  outStagger = 0.12,
  colorFor,
  style,
  align = 'left',
}) => {
  const frame = useCurrentFrame();
  const words = text.split(' ');
  return (
    <div
      style={{
        display: 'flex',
        flexWrap: 'wrap',
        justifyContent: align === 'center' ? 'center' : align === 'right' ? 'flex-end' : 'flex-start',
        columnGap: size * 0.24,
        fontFamily: font,
        fontWeight: weight,
        fontSize: size,
        letterSpacing: tracking,
        lineHeight,
        color,
        ...style,
      }}
    >
      {words.map((w, i) => {
        const p = prog(frame, start + i * stagger, dur, easeOut);
        const po = Math.min(1, Math.max(0, out * (1 + outStagger * words.length) - i * outStagger));
        const y = (1 - p) * 110 - po * 110;
        return (
          <span
            key={i}
            style={{ display: 'inline-block', overflow: 'hidden', paddingBottom: size * 0.08, marginBottom: -size * 0.08 }}
          >
            <span
              style={{
                display: 'inline-block',
                transform: `translateY(${y}%) rotate(${(1 - p) * 4}deg)`,
                transformOrigin: 'left bottom',
                color: colorFor?.(w, i) ?? color,
              }}
            >
              {w}
            </span>
          </span>
        );
      })}
    </div>
  );
};

/** Monospace eyebrow label with a leading tick. */
export const Eyebrow: React.FC<{
  children: React.ReactNode;
  p: number;
  color?: string;
  size?: number;
  style?: React.CSSProperties;
}> = ({ children, p, color = C.gold, size = 20, style }) => (
  <div
    style={{
      display: 'flex',
      alignItems: 'center',
      gap: 14,
      fontFamily: F.mono,
      fontWeight: 700,
      fontSize: size,
      letterSpacing: '0.22em',
      textTransform: 'uppercase',
      color,
      opacity: p,
      transform: `translateX(${(1 - p) * -24}px)`,
      ...style,
    }}
  >
    <span style={{ width: 34 * p, height: 2, background: color, display: 'inline-block' }} />
    {children}
  </div>
);

/* ------------------------------------------------------------------ misc */

/** A soft round glow used for light accents. */
export const Glow: React.FC<{ x: number; y: number; r: number; color: string; opacity?: number }> = ({
  x,
  y,
  r,
  color,
  opacity = 1,
}) => (
  <div
    style={{
      position: 'absolute',
      left: x - r,
      top: y - r,
      width: r * 2,
      height: r * 2,
      borderRadius: '50%',
      background: `radial-gradient(circle, ${color} 0%, transparent 70%)`,
      opacity,
      pointerEvents: 'none',
    }}
  />
);

/** Particles of light drifting upward — sparingly used in the finale. */
export const Motes: React.FC<{ count?: number; opacity?: number; color?: string }> = ({
  count = 40,
  opacity = 0.5,
  color = C.gold,
}) => {
  const frame = useCurrentFrame();
  const { w, h } = useLayout();
  return (
    <AbsoluteFill style={{ pointerEvents: 'none', opacity }}>
      {Array.from({ length: count }).map((_, i) => {
        const sx = rand(i + 1) * w;
        const speed = 0.3 + rand(i + 7) * 0.8;
        const y = (h + 40 - ((frame * speed + rand(i + 3) * h) % (h + 80)));
        const size = 1.5 + rand(i + 11) * 2.5;
        const tw = 0.4 + 0.6 * Math.abs(Math.sin(frame / 20 + i));
        return (
          <div
            key={i}
            style={{
              position: 'absolute',
              left: sx + Math.sin(frame / 40 + i) * 12,
              top: y,
              width: size,
              height: size,
              borderRadius: '50%',
              background: color,
              opacity: tw * 0.7,
              boxShadow: `0 0 ${size * 4}px ${color}`,
            }}
          />
        );
      })}
    </AbsoluteFill>
  );
};
