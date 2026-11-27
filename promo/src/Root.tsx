import React from 'react';
import { Composition } from 'remotion';
import { Film, FilmProps } from './Film';

const DURATION = 1200; // 40s @ 30fps

export const Root: React.FC = () => (
  <>
    <Composition
      id="ScanMarkMaster"
      component={Film}
      durationInFrames={DURATION}
      fps={30}
      width={1920}
      height={1080}
      defaultProps={{ audio: 'master', captions: false, ctaUrl: '' } satisfies FilmProps}
    />
    <Composition
      id="ScanMarkMasterNoVO"
      component={Film}
      durationInFrames={DURATION}
      fps={30}
      width={1920}
      height={1080}
      defaultProps={{ audio: 'nonarration', captions: false, ctaUrl: '' } satisfies FilmProps}
    />
    <Composition
      id="ScanMarkVertical"
      component={Film}
      durationInFrames={DURATION}
      fps={30}
      width={1080}
      height={1920}
      defaultProps={{ audio: 'master', captions: true, ctaUrl: '' } satisfies FilmProps}
    />
  </>
);
