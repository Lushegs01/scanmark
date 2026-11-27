import React from 'react';
import { useCurrentFrame } from 'remotion';
import vo from '../vo.json';
import { C, F, prog } from '../theme';
import { useLayout } from './core';

/** Narration captions, timed from the same vo.json the audio mix uses. */
export const Captions: React.FC = () => {
  const f = useCurrentFrame();
  const { w, h, vertical } = useLayout();
  const line = vo.vo.find((l) => f >= l.startFrame - 2 && f < l.startFrame + Math.round(l.durationSec * 30) + 6);
  if (!line) return null;
  const end = line.startFrame + Math.round(line.durationSec * 30) + 6;
  const o = prog(f, line.startFrame - 2, 5) * (1 - prog(f, end - 5, 5));
  return (
    <div
      style={{
        position: 'absolute',
        left: 0,
        width: w,
        top: h - (vertical ? 130 : 90),
        display: 'flex',
        justifyContent: 'center',
        opacity: o,
        zIndex: 100,
      }}
    >
      <div
        style={{
          maxWidth: w * 0.86,
          textAlign: 'center',
          padding: '10px 20px',
          borderRadius: 12,
          background: 'rgba(0,0,0,0.62)',
          fontFamily: F.display,
          fontWeight: 600,
          fontSize: vertical ? 36 : 30,
          lineHeight: 1.25,
          color: C.white,
        }}
      >
        {line.text}
      </div>
    </div>
  );
};
