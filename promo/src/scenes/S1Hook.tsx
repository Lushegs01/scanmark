import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import { Backdrop, MaskWords, useLayout } from '../components/core';
import { C, F, easeInOut, easeOut, prog } from '../theme';

/**
 * 0:00–0:04  THE HOOK
 * Solid gold LEARNING against a hollow, fleeing ATTENDANCE: the whole argument
 * of the film in two typographic gestures.
 */
export const S1Hook: React.FC = () => {
  const f = useCurrentFrame();
  const { vertical } = useLayout();
  const size = vertical ? 150 : 200;
  const left = vertical ? 90 : 170;

  // faint register rules drifting upward — paper, before we ever see paper
  const ruleShift = f * 0.6;

  const out1 = prog(f, 54, 16, easeInOut);
  const out2 = prog(f, 104, 14, easeInOut);
  const goldRule = prog(f, 0, 26, easeOut) * (1 - prog(f, 102, 14, easeInOut));

  const word = 'ATTENDANCE.';
  return (
    <AbsoluteFill>
      <Backdrop glow="rgba(0,168,84,0.13)" glowX={30} glowY={45} />
      <AbsoluteFill
        style={{
          opacity: 0.05,
          backgroundImage: `linear-gradient(${C.white} 1px, transparent 1px)`,
          backgroundSize: '100% 72px',
          backgroundPosition: `0 ${-ruleShift}px`,
        }}
      />
      {/* red margin line of a register sheet */}
      <div
        style={{
          position: 'absolute',
          left: left - 48,
          top: 0,
          bottom: 0,
          width: 2,
          background: 'rgba(229,72,77,0.35)',
          transform: `scaleY(${goldRule})`,
          transformOrigin: 'top',
        }}
      />

      {/* beat 1 */}
      <div style={{ position: 'absolute', left, top: vertical ? 620 : 240 }}>
        <MaskWords text="CLASS TIME" start={4} size={size} out={out1} stagger={4} />
        <MaskWords text="IS FOR" start={10} size={size} out={out1} stagger={4} />
        <MaskWords text="LEARNING." start={17} size={size} out={out1} color={C.gold} />
      </div>

      {/* beat 2 */}
      <div style={{ position: 'absolute', left, top: vertical ? 700 : 370 }}>
        <MaskWords text="NOT CHASING" start={60} size={size * 0.62} out={out2} weight={800} color={C.mute} stagger={4} />
        <div
          style={{
            display: 'flex',
            fontFamily: F.display,
            fontWeight: 900,
            fontSize: vertical ? size * 0.8 : size * 1.08,
            letterSpacing: '-0.035em',
            lineHeight: 1,
            marginTop: 8,
          }}
        >
          {word.split('').map((ch, i) => {
            // letters arrive like they're being pursued: fast, trailing, slightly late
            const p = prog(f, 64 + i * 1.6, 20, easeOut);
            const o = prog(f, 103 + (word.length - i) * 0.6, 12, easeInOut);
            const x = (1 - p) * (600 + i * 40) - o * 900;
            const blur = Math.abs(1 - p) * 14 + o * 14;
            return (
              <span
                key={i}
                style={{
                  display: 'inline-block',
                  color: 'transparent',
                  WebkitTextStroke: `2.5px ${C.white}`,
                  transform: `translateX(${x}px) skewX(${-(1 - p) * 18 - o * 18}deg)`,
                  opacity: Math.min(p * 1.4, 1) * (1 - o),
                  filter: `blur(${blur}px)`,
                }}
              >
                {ch}
              </span>
            );
          })}
        </div>
      </div>
    </AbsoluteFill>
  );
};
