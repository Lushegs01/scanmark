import React from 'react';
import { AbsoluteFill, useCurrentFrame } from 'remotion';
import { ProjectorCard, PhoneFrame, ScannerScreen } from '../components/AppUI';
import { Backdrop, BlueprintGrid, Glow, useLayout } from '../components/core';
import { LogoMark, Wordmark } from '../components/QR';
import { C, F, easeIn, easeInOut, easeOut, lerp, prog, rand } from '../theme';
import { CHAOS_COUNT, chaosPos } from './S2Problem';

/** What the phone's camera sees: the projector, a little soft, a little handheld. */
export const CameraFeed: React.FC<{ f: number; align: number; morph?: number }> = ({ f, align, morph = 0 }) => {
  const dx = Math.sin(f / 13) * 10 * (1 - align) + Math.sin(f / 5) * 1.5;
  const dy = Math.cos(f / 17) * 8 * (1 - align) + Math.cos(f / 6) * 1.2;
  const sc = lerp(align, 0.5, 0.56);
  return (
    <div style={{ position: 'absolute', inset: 0, background: 'radial-gradient(80% 60% at 50% 45%, #2a3a33 0%, #0b120f 70%)' }}>
      {/* a soft classroom: light from the projector, silhouettes of rows */}
      <div style={{ position: 'absolute', left: -40, right: -40, bottom: 0, height: '30%', background: 'linear-gradient(180deg, transparent, rgba(0,0,0,.65))' }} />
      <div
        style={{
          position: 'absolute',
          left: '50%',
          top: '47%',
          transform: `translate(-50%,-50%) translate(${dx}px, ${dy}px) scale(${sc}) rotate(${(1 - align) * -3}deg)`,
          filter: `blur(${(1 - align) * 1.6 + 0.3}px) brightness(0.92) contrast(1.05)`,
        }}
      >
        <ProjectorCard minimal qrSize={330} morph={morph} />
      </div>
    </div>
  );
};

/**
 * 0:10–0:15.8  THE SOLUTION
 * The loose squares from the problem scene organise themselves into the
 * ScanMark mark; the check strikes through in gold. The mark then becomes the
 * real projector screen, and a phone locks onto it.
 */
export const S3Solution: React.FC = () => {
  const f = useCurrentFrame();
  const { vertical, w, h } = useLayout();
  const cx = w / 2;
  const cy = h / 2;

  /* --- logo build --- */
  const gather = prog(f, 0, 34, easeInOut);
  const modules = prog(f, 12, 30, easeOut);
  const check = prog(f, 32, 16, easeInOut);
  const glow = prog(f, 44, 10) * (1 - prog(f, 60, 30));
  const lock = prog(f, 48, 20, easeInOut); // mark slides aside for the wordmark
  const word = prog(f, 50, 20, easeOut);
  const logoOut = prog(f, 70, 15, easeIn);

  const markSize = vertical ? 330 : 300;
  const lockupShift = vertical ? 0 : lerp(lock, 0, -330);
  const markY = vertical ? lerp(lock, 0, -150) : 0;

  /* --- product reveal --- */
  const cardIn = prog(f, 82, 28, easeOut);
  const qrReveal = prog(f, 86, 28, easeOut);
  const phoneIn = prog(f, 96, 30, easeOut);
  const align = prog(f, 112, 26, easeInOut);
  const found = f >= 140;
  const lockPulse = prog(f, 140, 14, easeOut);
  const whip = prog(f, 164, 10, easeIn);

  const cardX = vertical ? cx : 700;
  const cardY = vertical ? 640 : cy + 10;
  const phoneX = vertical ? cx + 150 : 1310;
  const phoneY = vertical ? 1330 : cy + 20;
  const phoneW = vertical ? 400 : 360;

  // beam from the phone's lens to the QR
  const beam = prog(f, 112, 14) * (1 - prog(f, 150, 14));

  return (
    <AbsoluteFill style={{ transform: `translateX(${-whip * 500}px)`, filter: `blur(${whip * 18}px)`, opacity: 1 - whip * 0.6 }}>
      <Backdrop glow="rgba(0,168,84,0.24)" glowY={48} />
      <BlueprintGrid opacity={0.045 * prog(f, 20, 30)} offset={f * 0.3} />

      {/* loose squares gather to the centre */}
      {gather < 1 &&
        Array.from({ length: CHAOS_COUNT }).map((_, i) => {
          const s0 = chaosPos(i, cx, cy, vertical ? 620 : 820);
          const delay = rand(i * 2.3) * 0.35;
          const p = Math.max(0, Math.min(1, (gather - delay) / (1 - delay)));
          const e = easeInOut(p);
          const size = (14 + rand(i * 5) * 10) * (1 - e * 0.6);
          const tx = cx + (rand(i * 9) - 0.5) * markSize * 0.9;
          const ty = cy + (rand(i * 4) - 0.5) * markSize * 0.9;
          return (
            <div
              key={i}
              style={{
                position: 'absolute',
                left: lerp(e, s0.x, tx) - size / 2,
                top: lerp(e, s0.y, ty) - size / 2,
                width: size,
                height: size,
                background: i % 9 === 0 ? C.gold : C.white,
                opacity: 0.85 * (1 - prog(p, 0.75, 0.25)),
                transform: `rotate(${s0.rot * (1 - e)}deg)`,
              }}
            />
          );
        })}

      {/* lockup */}
      {logoOut < 1 && (
        <div
          style={{
            position: 'absolute',
            left: 0,
            top: 0,
            width: w,
            height: h,
            transform: `translateY(${-logoOut * 120}px) scale(${1 - logoOut * 0.15})`,
            opacity: 1 - logoOut,
            filter: `blur(${logoOut * 8}px)`,
          }}
        >
          <Glow x={cx + lockupShift} y={cy + markY} r={markSize * 1.1} color="rgba(255,215,0,0.22)" opacity={glow} />
          <div style={{ position: 'absolute', left: cx + lockupShift - markSize / 2, top: cy + markY - markSize * 0.47 }}>
            <LogoMark id="s3" size={markSize} modules={modules} check={check} fg={C.white} checkColor={C.gold} glow={glow} />
          </div>
          <div
            style={{
              position: 'absolute',
              left: vertical ? 0 : cx + lockupShift + markSize * 0.62,
              width: vertical ? w : undefined,
              textAlign: vertical ? 'center' : 'left',
              top: vertical ? cy + 40 : cy - 92,
              clipPath: vertical ? `inset(0 ${(1 - word) * 50}% 0 ${(1 - word) * 50}%)` : `inset(0 ${(1 - word) * 100}% 0 0)`,
            }}
          >
            <Wordmark size={vertical ? 150 : 156} scanColor={C.white} markColor={C.gold} />
            <div
              style={{
                fontFamily: F.mono,
                fontWeight: 700,
                fontSize: vertical ? 22 : 22,
                letterSpacing: '0.24em',
                color: C.mute,
                marginTop: 4,
                opacity: prog(f, 60, 14),
              }}
            >
              QR ATTENDANCE FOR UNIVERSITY CLASSROOMS
            </div>
          </div>
        </div>
      )}

      {/* beam */}
      {beam > 0 && !vertical && (
        <svg width={w} height={h} style={{ position: 'absolute', inset: 0, opacity: beam }}>
          <defs>
            <linearGradient id="beamG" x1="1" x2="0">
              <stop offset="0" stopColor={C.signal} stopOpacity="0.35" />
              <stop offset="1" stopColor={C.signal} stopOpacity="0" />
            </linearGradient>
          </defs>
          <polygon points={`${phoneX - 40},${phoneY - 40} ${phoneX - 40},${phoneY + 40} ${cardX + 30},${cardY + 150} ${cardX + 30},${cardY - 230}`} fill="url(#beamG)" />
        </svg>
      )}

      {/* the projector */}
      {cardIn > 0 && (
        <div
          style={{
            position: 'absolute',
            left: cardX,
            top: cardY,
            transform: `translate(-50%,-50%) perspective(2200px) rotateY(${lerp(cardIn, 30, vertical ? 0 : 14)}deg) rotateX(${lerp(cardIn, 12, 2)}deg) translateY(${(1 - cardIn) * 260}px) scale(${vertical ? 1.15 : 1.02})`,
            opacity: Math.min(1, cardIn * 1.6),
          }}
        >
          <ProjectorCard qrSize={vertical ? 380 : 340} qrReveal={qrReveal} seconds={12} />
          {found && (
            <div
              style={{
                position: 'absolute',
                left: '50%',
                top: vertical ? 300 : 280,
                width: 360,
                height: 360,
                transform: `translate(-50%,-50%) scale(${1 + lockPulse * 0.4})`,
                borderRadius: 24,
                border: `3px solid ${C.signal}`,
                opacity: 1 - lockPulse,
              }}
            />
          )}
        </div>
      )}

      {/* the phone */}
      {phoneIn > 0 && (
        <div
          style={{
            position: 'absolute',
            left: phoneX,
            top: phoneY,
            transform: `translate(-50%,-50%) perspective(2000px) rotateY(${lerp(phoneIn, -40, vertical ? -4 : -12)}deg) rotateZ(${lerp(phoneIn, 8, 2) + Math.sin(f / 20) * 0.6}deg) translateY(${(1 - phoneIn) * 500}px) scale(${1 + lockPulse * 0.02 - lockPulse * lockPulse * 0.02})`,
          }}
        >
          <PhoneFrame width={phoneW}>
            <ScannerScreen frame={f} state={found ? 'found' : 'scanning'} lock={lockPulse} feed={<CameraFeed f={f} align={align} />} />
          </PhoneFrame>
          {found && (
            <Glow x={phoneW / 2} y={phoneW * 1.08} r={phoneW * 0.9} color="rgba(43,224,122,0.35)" opacity={1 - lockPulse} />
          )}
        </div>
      )}
    </AbsoluteFill>
  );
};
