import React from 'react';
import { AbsoluteFill, Audio, Sequence, staticFile } from 'remotion';
import { Captions } from './components/Captions';
import { Grain, LayoutProvider } from './components/core';
import { loadFonts } from './fonts';
import { S1Hook } from './scenes/S1Hook';
import { S2Problem } from './scenes/S2Problem';
import { S3Solution } from './scenes/S3Solution';
import { S4Experience } from './scenes/S4Experience';
import { S5Value } from './scenes/S5Value';
import { S6Brand } from './scenes/S6Brand';
import { C } from './theme';

loadFonts();

export type FilmProps = {
  /** which mix to play: with narration, or music + sound design only */
  audio: 'master' | 'nonarration' | 'none';
  /** burn the narration in as captions (used for the 9:16 social cut) */
  captions: boolean;
  /** verified product URL for the end card; empty hides the line */
  ctaUrl: string;
};

/** Scene boundaries, in frames. Audio cues in audio/build_audio.py use the same numbers. */
export const SCENES = {
  hook: [0, 120],
  problem: [114, 300], // starts 6f early: crossfades over the hook's exit
  solution: [300, 474],
  experience: [474, 780],
  value: [768, 1002], // starts 12f early: crossfades over the walkthrough's exit
  brand: [1002, 1200],
} as const;

const S = (k: keyof typeof SCENES) => ({ from: SCENES[k][0], durationInFrames: SCENES[k][1] - SCENES[k][0] });

export const Film: React.FC<FilmProps> = ({ audio, captions, ctaUrl }) => (
  <LayoutProvider>
    <AbsoluteFill style={{ background: C.night }}>
      <Sequence {...S('hook')} name="01 Hook">
        <S1Hook />
      </Sequence>
      <Sequence {...S('problem')} name="02 Problem">
        <S2Problem />
      </Sequence>
      <Sequence {...S('solution')} name="03 Solution">
        <S3Solution />
      </Sequence>
      <Sequence {...S('experience')} name="04 Experience">
        <S4Experience />
      </Sequence>
      <Sequence {...S('value')} name="05 Value">
        <S5Value />
      </Sequence>
      <Sequence {...S('brand')} name="06 Brand">
        <S6Brand ctaUrl={ctaUrl} />
      </Sequence>
      <Grain opacity={0.06} />
      {captions && <Captions />}
      {audio !== 'none' && (
        <Audio src={staticFile(audio === 'master' ? 'audio/mix_master.wav' : 'audio/mix_nonarration.wav')} />
      )}
    </AbsoluteFill>
  </LayoutProvider>
);
