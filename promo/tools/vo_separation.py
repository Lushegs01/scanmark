"""QC: narration level over music and SFX, per line, in the speech band (300 Hz-4 kHz)."""
import json, sys, wave, importlib.util
import numpy as np
spec = importlib.util.spec_from_file_location('b', 'audio/build_audio.py'); b = importlib.util.module_from_spec(spec); spec.loader.exec_module(b)
def rd(p):
    w = wave.open(p); return np.frombuffer(w.readframes(w.getnframes()), '<i2').reshape(-1, 2).astype(float).mean(1) / 32768
SR = 48000
m, s, v = [b.fft_filter(rd(f'audio/out/{k}.wav'), lo=300, hi=4000) for k in ('music', 'sfx', 'vo')]
vv = np.stack([v, v], 1)
M = m * b.db(b.MUSIC_DB) * b.duck_envelope(vv, b.MUSIC_DUCK_DB)
S = s * b.db(b.SFX_DB) * b.duck_envelope(vv, b.SFX_DUCK_DB)
V = v * b.db(b.VO_DB)
rms = lambda x: 20 * np.log10(np.sqrt((x ** 2).mean()) + 1e-9)
worst = 99
for l in json.load(open('src/vo.json'))['vo']:
    a = int(l['startFrame'] / 30 * SR); e = a + int(l['durationSec'] * SR)
    dm, ds = rms(V[a:e]) - rms(M[a:e]), rms(V[a:e]) - rms(S[a:e])
    worst = min(worst, dm, ds)
    print(f"{l['id']:>2}  VO over music {dm:5.1f} dB   VO over sfx {ds:5.1f} dB   {l['text'][:40]}")
print('worst', round(worst, 1))
