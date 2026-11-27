import { continueRender, delayRender, staticFile } from 'remotion';

/** Every face the film uses ships in public/fonts, so renders never depend on the network. */
const faces: Array<[string, string, string]> = [
  ['Poppins', 'poppins-400-latin.woff2', '400'],
  ['Poppins', 'poppins-500-latin.woff2', '500'],
  ['Poppins', 'poppins-600-latin.woff2', '600'],
  ['Poppins', 'poppins-700-latin.woff2', '700'],
  ['Poppins', 'poppins-800-latin.woff2', '800'],
  ['Inter Display', 'InterDisplay-Medium.otf', '500'],
  ['Inter Display', 'InterDisplay-SemiBold.otf', '600'],
  ['Inter Display', 'InterDisplay-Bold.otf', '700'],
  ['Inter Display', 'InterDisplay-Black.otf', '900'],
  ['JetBrains Mono', 'JetBrainsMono-Medium.ttf', '500'],
  ['JetBrains Mono', 'JetBrainsMono-Bold.ttf', '700'],
  ['JetBrains Mono', 'JetBrainsMono-ExtraBold.ttf', '800'],
  // Font Awesome Free 6 solid (SIL OFL 1.1) — the subset ScanMark itself ships
  ['FA', 'fa-solid-900.woff2', '900'],
];

let started = false;
export const loadFonts = () => {
  if (started || typeof document === 'undefined') return;
  started = true;
  const handle = delayRender('Loading fonts');
  Promise.all(
    faces.map(([family, file, weight]) => {
      const face = new FontFace(family, `url(${staticFile(`fonts/${file}`)})`, { weight });
      return face.load().then((f) => (document.fonts as unknown as { add: (f: FontFace) => void }).add(f));
    }),
  )
    .then(() => continueRender(handle))
    .catch((err) => {
      console.error(err);
      continueRender(handle);
    });
};
