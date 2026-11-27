import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import { Backdrop, Glow, MaskWords, Motes, useLayout } from '../components/core';
import { LogoMark } from '../components/QR';
import { C, F, easeInOut, easeOut, prog } from '../theme';

/**
 * 0:33.4–0:40  THE BRAND
 * The mark assembles once more — this time for keeps — and the line lands.
 * Held for over two seconds so it can be read.
 */
export const S6Brand: React.FC<{ ctaUrl: string }> = ({ ctaUrl }) => {
  const f = useCurrentFrame();
  const { vertical, w, h } = useLayout();
  const cx = w / 2;

  const modules = prog(f, 2, 30, easeOut);
  const check = prog(f, 22, 14, easeInOut);
  const glow = prog(f, 34, 8) * (1 - prog(f, 46, 40) * 0.6);
  const settle = prog(f, 34, 40, easeOut);
  const track = prog(f, 34, 34, easeOut);
  const rule = prog(f, 86, 22, easeInOut);
  const cta = prog(f, 98, 22, easeOut);
  const url = prog(f, 110, 20, easeOut);
  const sweep = prog(f, 120, 40, easeInOut);
  const endFade = prog(f, 190, 8, easeInOut);

  const markSize = vertical ? 300 : 230;
  const markY = vertical ? 560 : 150;
  const titleY = vertical ? markY + markSize * 0.95 + 40 : 418;
  const titleSize = vertical ? 128 : 150;

  return (
    <AbsoluteFill style={{ opacity: 1 - endFade, transform: `scale(${1 + prog(f, 60, 138, (x) => x) * 0.035})` }}>
      <Backdrop tint="#021309" glow="rgba(0,168,84,0.30)" glowY={vertical ? 40 : 36} glowSize={80} dim={0.6} />
      <Motes count={34} opacity={0.35 * prog(f, 20, 40)} />
      <Glow x={cx} y={markY + markSize * 0.45} r={markSize * 1.5} color="rgba(255,215,0,0.18)" opacity={glow} />

      {/* mark */}
      <div style={{ position: 'absolute', left: cx - markSize / 2, top: markY, transform: `scale(${1.08 - settle * 0.08})` }}>
        <LogoMark id="s6" size={markSize} modules={modules} check={check} fg={C.white} checkColor={C.gold} glow={glow} />
        {/* light sweep */}
        <div
          style={{
            position: 'absolute',
            inset: 0,
            background: `linear-gradient(105deg, transparent ${sweep * 140 - 40}%, rgba(255,255,255,0.35) ${sweep * 140 - 25}%, transparent ${sweep * 140 - 10}%)`,
            mixBlendMode: 'overlay',
            WebkitMaskImage: 'linear-gradient(black, black)',
            opacity: sweep > 0 && sweep < 1 ? 1 : 0,
          }}
        />
      </div>

      {/* SCANMARK */}
      <div
        style={{
          position: 'absolute',
          left: 0,
          width: w,
          top: titleY,
          textAlign: 'center',
          fontFamily: F.display,
          fontWeight: 900,
          fontSize: titleSize,
          lineHeight: 1,
          color: C.white,
          letterSpacing: `${0.5 - track * 0.36}em`,
          paddingLeft: `${0.5 - track * 0.36}em`,
          opacity: track,
          filter: `blur(${(1 - track) * 10}px)`,
        }}
      >
        SCANMARK
      </div>

      {/* line */}
      <div style={{ position: 'absolute', left: 0, width: w, top: titleY + titleSize + (vertical ? 46 : 36) }}>
        <MaskWords
          text="EVERY PRESENCE, ACCOUNTED FOR."
          start={62}
          stagger={4}
          size={vertical ? 40 : 44}
          weight={700}
          color={C.gold}
          tracking="0.16em"
          align="center"
        />
      </div>

      <div
        style={{
          position: 'absolute',
          left: cx - 160 * rule,
          width: 320 * rule,
          top: titleY + titleSize + (vertical ? 150 : 128),
          height: 1.5,
          background: 'rgba(244,247,245,0.25)',
        }}
      />

      {/* CTA */}
      <div
        style={{
          position: 'absolute',
          left: 0,
          width: w,
          top: titleY + titleSize + (vertical ? 196 : 166),
          display: 'flex',
          flexDirection: 'column',
          alignItems: 'center',
          gap: 18,
        }}
      >
        <div
          style={{
            opacity: cta,
            transform: `translateY(${(1 - cta) * 20}px)`,
            display: 'flex',
            alignItems: 'center',
            gap: 16,
            padding: vertical ? '22px 38px' : '18px 34px',
            borderRadius: 60,
            background: 'linear-gradient(135deg, rgba(0,122,61,0.55), rgba(0,90,43,0.35))',
            border: '1px solid rgba(255,255,255,0.18)',
            fontFamily: '"Poppins"',
            fontWeight: 600,
            fontSize: vertical ? 34 : 30,
            color: C.white,
            boxShadow: '0 20px 50px rgba(0,0,0,0.35)',
          }}
        >
          Modernize classroom attendance.
          <span style={{ color: C.gold, transform: `translateX(${Math.sin(f / 8) * 3}px)`, display: 'inline-block' }}>→</span>
        </div>
        {ctaUrl ? (
          <div style={{ opacity: url, fontFamily: F.mono, fontWeight: 700, fontSize: vertical ? 30 : 26, letterSpacing: '0.08em', color: C.mute }}>{ctaUrl}</div>
        ) : null}
      </div>

      {/* vertical gets a top line to balance the frame */}
      {vertical && (
        <div style={{ position: 'absolute', top: 240, left: 0, width: w, textAlign: 'center', fontFamily: F.mono, fontWeight: 700, fontSize: 22, letterSpacing: '0.3em', color: C.mute, opacity: prog(f, 40, 20) }}>
          QR ATTENDANCE · UNIVERSITY CLASSROOMS
        </div>
      )}
    </AbsoluteFill>
  );
};
