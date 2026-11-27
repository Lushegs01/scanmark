"""
ScanMark promo — original score and sound design, synthesised from scratch.

Nothing here is sampled: every sound is generated from oscillators and noise,
so the soundtrack is wholly original to this production (see audio/LICENSE.md).

    python3 audio/build_audio.py          # needs numpy; ffmpeg on PATH

Writes
    audio/out/music.wav, sfx.wav, vo.wav      (stems, 48 kHz stereo, unmastered)
    public/audio/mix_master.wav              (music + sfx + narration, -14 LUFS)
    public/audio/mix_nonarration.wav         (music + sfx, -14 LUFS)

All cue times are frame numbers at 30 fps and match src/scenes/*.tsx.
"""
import json
import os
import subprocess
import wave

import numpy as np

SR = 48000
FPS = 30
DUR = 40.0
N = int(SR * DUR)
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RNG = np.random.default_rng(20261127)


def fr(frame):
    """frame number → sample index"""
    return int(round(frame / FPS * SR))


def t_(n):
    return np.arange(n) / SR


# ----------------------------------------------------------------- utilities

def env_adsr(n, a=0.005, d=0.1, s=0.0, r=0.1, sus_len=None):
    a_n, d_n, r_n = int(a * SR), int(d * SR), int(r * SR)
    sus_n = max(0, n - a_n - d_n - r_n) if sus_len is None else int(sus_len * SR)
    e = np.concatenate([
        np.linspace(0, 1, max(a_n, 1), endpoint=False),
        np.linspace(1, s, max(d_n, 1), endpoint=False),
        np.full(sus_n, s),
        np.linspace(s, 0, max(r_n, 1)),
    ])
    return np.pad(e, (0, max(0, n - len(e))))[:n]


def exp_decay(n, tau):
    return np.exp(-t_(n) / tau)


def fft_filter(x, lo=None, hi=None, slope=2.0):
    """Static band filter in the frequency domain with soft (Butterworth-like) skirts."""
    X = np.fft.rfft(x)
    f = np.fft.rfftfreq(len(x), 1 / SR)
    g = np.ones_like(f)
    if hi:
        g *= 1 / np.sqrt(1 + (f / hi) ** (2 * slope))
    if lo:
        with np.errstate(divide='ignore'):
            g *= 1 / np.sqrt(1 + (lo / np.maximum(f, 1e-3)) ** (2 * slope))
    return np.fft.irfft(X * g, len(x))


def stft_band(x, centers, width_oct=1.0, nfft=2048, hop=512):
    """Time-varying band-pass: `centers` is a function of normalised time 0..1 → Hz."""
    win = np.hanning(nfft)
    pad = np.pad(x, (nfft, nfft))
    out = np.zeros_like(pad)
    norm = np.zeros_like(pad)
    freqs = np.fft.rfftfreq(nfft, 1 / SR)
    nframes = (len(pad) - nfft) // hop
    for i in range(nframes):
        s = i * hop
        seg = pad[s:s + nfft] * win
        c = max(30.0, centers(min(1.0, max(0.0, (s - nfft) / max(1, len(x))))))
        g = np.exp(-0.5 * (np.log2(np.maximum(freqs, 1) / c) / (width_oct / 2)) ** 2)
        out[s:s + nfft] += np.fft.irfft(np.fft.rfft(seg) * g, nfft) * win
        norm[s:s + nfft] += win ** 2
    out = out / np.maximum(norm, 1e-6)
    return out[nfft:nfft + len(x)]


def reverb_ir(seconds=2.4, damp=5000, seed=1):
    rng = np.random.default_rng(seed)
    n = int(seconds * SR)
    ir = np.zeros((n, 2))
    for ch in range(2):
        noise = rng.standard_normal(n) * np.exp(-t_(n) / (seconds / 6.5))
        ir[:, ch] = fft_filter(noise, hi=damp, slope=1)
    ir[: int(0.012 * SR)] *= np.linspace(0, 1, int(0.012 * SR))[:, None]
    return ir / np.sqrt((ir ** 2).sum(axis=0))


def convolve(x, ir):
    """FFT convolution of a stereo signal with a stereo IR (same length out)."""
    n = len(x) + len(ir)
    nfft = 1 << (n - 1).bit_length()
    out = np.zeros((len(x), 2))
    for ch in range(2):
        out[:, ch] = np.fft.irfft(np.fft.rfft(x[:, ch], nfft) * np.fft.rfft(ir[:, ch], nfft), nfft)[: len(x)]
    return out


def pan(mono, p=0.0):
    """equal-power pan, p in [-1, 1]"""
    a = (p + 1) * np.pi / 4
    return np.stack([mono * np.cos(a), mono * np.sin(a)], axis=1)


def place(buf, sig, start, gain=1.0):
    if sig.ndim == 1:
        sig = pan(sig)
    s = max(0, start)
    e = min(len(buf), start + len(sig))
    if e > s:
        buf[s:e] += sig[s - start: e - start] * gain


def midi(m):
    return 440.0 * 2 ** ((m - 69) / 12)


def db(x):
    return 10 ** (x / 20)


# ------------------------------------------------------------------ voices

def additive(freq, n, bright=0.5, voices=3, detune=0.08, odd_only=False):
    """Warm saw/square-ish tone by additive synthesis; bright 0..1 sets the roll-off."""
    t = t_(n)
    out = np.zeros(n)
    nh = 14
    for v in range(voices):
        dt = (v - (voices - 1) / 2) * detune / max(1, voices - 1) * 2
        f0 = freq * 2 ** (dt / 12)
        ph = RNG.uniform(0, 2 * np.pi)
        for h in range(1, nh + 1):
            if odd_only and h % 2 == 0:
                continue
            fh = f0 * h
            if fh > 14000:
                break
            amp = (1 / h) * np.exp(-(h - 1) * (1.2 - bright))
            out += amp * np.sin(2 * np.pi * fh * t + ph * h)
    return out / voices


def pad_chord(notes, n, bright=0.35, attack=0.8, release=1.2):
    sig = sum(additive(midi(m), n, bright=bright, voices=3, detune=0.12) for m in notes) / len(notes)
    return sig * env_adsr(n, a=attack, d=0.3, s=0.85, r=release)


def pluck(freq, dur=0.45, bright=0.8):
    n = int(dur * SR)
    t = t_(n)
    s = np.sin(2 * np.pi * freq * t) + 0.35 * np.sin(2 * np.pi * freq * 2 * t) * np.exp(-t / 0.05) \
        + 0.18 * np.sin(2 * np.pi * freq * 3 * t) * np.exp(-t / 0.03) * bright
    return s * exp_decay(n, dur / 4) * env_adsr(n, a=0.002, d=0.01, s=1, r=0.02)


def bell(freq, dur=1.6, idx=2.2, ratio=3.5):
    """two-operator FM bell"""
    n = int(dur * SR)
    t = t_(n)
    mod = idx * np.exp(-t / (dur / 5)) * np.sin(2 * np.pi * freq * ratio * t)
    return np.sin(2 * np.pi * freq * t + mod) * exp_decay(n, dur / 4) * env_adsr(n, a=0.002, d=0.01, s=1, r=0.05)


def kick(dur=0.45, f0=110, f1=42):
    n = int(dur * SR)
    t = t_(n)
    f = f1 + (f0 - f1) * np.exp(-t / 0.035)
    ph = 2 * np.pi * np.cumsum(f) / SR
    click = fft_filter(RNG.standard_normal(n), lo=1500, hi=6000) * np.exp(-t / 0.004) * 0.15
    return (np.sin(ph) * np.exp(-t / 0.16) + click) * 0.9


def hat(dur=0.07, open_=False):
    n = int((0.25 if open_ else dur) * SR)
    t = t_(n)
    s = fft_filter(RNG.standard_normal(n), lo=7000, hi=15000)
    return s * np.exp(-t / (0.06 if open_ else 0.014)) * 0.5


def sub_bass(freq, dur):
    n = int(dur * SR)
    t = t_(n)
    s = np.sin(2 * np.pi * freq * t) + 0.25 * np.sin(2 * np.pi * freq * 2 * t)
    return s * env_adsr(n, a=0.01, d=0.1, s=0.8, r=0.08)


# --------------------------------------------------------------------- sfx

def sfx_whoosh(dur=0.55, f0=400, f1=3500, width=1.4, peak=0.55):
    n = int(dur * SR)
    noise = RNG.standard_normal(n)
    s = stft_band(noise, lambda u: f0 * (f1 / f0) ** u, width_oct=width)
    u = np.linspace(0, 1, n)
    e = np.where(u < peak, (u / peak) ** 2, ((1 - u) / (1 - peak)) ** 1.5)
    return s * e


def sfx_riser(dur=1.2, f0=300, f1=5000):
    n = int(dur * SR)
    u = np.linspace(0, 1, n)
    noise = stft_band(RNG.standard_normal(n), lambda x: f0 * (f1 / f0) ** (x ** 1.5), width_oct=1.2)
    f = 110 * 2 ** (u * 2.5)
    tone = np.sin(2 * np.pi * np.cumsum(f) / SR) * 0.25
    return (noise + tone) * u ** 2.2


def sfx_impact(dur=2.2, sub=50, bright=1.0):
    n = int(dur * SR)
    t = t_(n)
    f = sub * 0.7 + sub * 0.6 * np.exp(-t / 0.06)
    body = np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t / 0.45)
    crack = fft_filter(RNG.standard_normal(n), lo=200, hi=4000 * bright) * np.exp(-t / 0.05) * 0.5
    return body + crack


def sfx_click(gain=1.0, tone=2400):
    n = int(0.03 * SR)
    t = t_(n)
    s = fft_filter(RNG.standard_normal(n), lo=2500, hi=9000) * np.exp(-t / 0.0025) * 0.6
    s += np.sin(2 * np.pi * tone * t) * np.exp(-t / 0.006) * 0.5
    return s * gain


def sfx_pop(f0=1100, f1=600, dur=0.09):
    n = int(dur * SR)
    t = t_(n)
    f = f1 + (f0 - f1) * np.exp(-t / 0.015)
    return np.sin(2 * np.pi * np.cumsum(f) / SR) * np.exp(-t / (dur / 4)) * env_adsr(n, a=0.001, d=0.001, s=1, r=0.01)


def sfx_tick(f=3200):
    n = int(0.03 * SR)
    t = t_(n)
    s = fft_filter(RNG.standard_normal(n), lo=f * 0.7, hi=f * 1.4) * np.exp(-t / 0.003)
    s += 0.4 * np.sin(2 * np.pi * 900 * t) * np.exp(-t / 0.008)
    return s


def sfx_paper(dur=0.9, density=60):
    n = int(dur * SR)
    out = np.zeros(n)
    for _ in range(int(density * dur)):
        k = int(RNG.uniform(0, n - 3000))
        ln = int(RNG.uniform(300, 2800))
        g = RNG.uniform(0.2, 1.0)
        out[k:k + ln] += RNG.standard_normal(ln) * np.hanning(ln) * g
    return fft_filter(out, lo=1200, hi=7000) * np.hanning(n) ** 0.3


def sfx_scribble(dur=1.5):
    n = int(dur * SR)
    t = t_(n)
    am = np.clip(np.sin(2 * np.pi * 5.5 * t + 3 * np.sin(2 * np.pi * 0.7 * t)), 0, 1) ** 1.5
    s = fft_filter(RNG.standard_normal(n), lo=1800, hi=5500) * am
    return s * env_adsr(n, a=0.05, d=0.05, s=1, r=0.1)


def sfx_sparkle(dur=0.5, count=10, lo=2800, hi=6000, seed=0):
    rng = np.random.default_rng(seed)
    n = int(dur * SR)
    out = np.zeros(n + SR)
    for _ in range(count):
        k = int(rng.uniform(0, n))
        f = rng.uniform(lo, hi)
        ln = int(0.12 * SR)
        tt = t_(ln)
        out[k:k + ln] += np.sin(2 * np.pi * f * tt) * np.exp(-tt / 0.025) * rng.uniform(0.3, 1)
    return out[: n + int(0.12 * SR)]


def sfx_scan_sweep(dur=0.9):
    """the scanner looking: a soft rising shimmer with a gentle tremolo"""
    n = int(dur * SR)
    t = t_(n)
    u = t / dur
    f = 900 * 2 ** (u * 1.4)
    s = np.sin(2 * np.pi * np.cumsum(f) / SR) * (0.5 + 0.5 * np.sin(2 * np.pi * 14 * t))
    air = stft_band(RNG.standard_normal(n), lambda x: 3000 + 3000 * x, width_oct=0.8) * 0.5
    return (s * 0.35 + air) * np.sin(np.pi * u) ** 1.2


def sfx_scan_lock():
    """the satisfying lock-on: a bright two-step chirp with a glassy tail"""
    a = sfx_pop(f0=2400, f1=1568, dur=0.07)
    b = sfx_pop(f0=3300, f1=2093, dur=0.12)
    tail = bell(2093, dur=0.9, idx=1.2, ratio=2.01) * 0.35
    out = np.zeros(int(1.0 * SR))
    out[: len(a)] += a
    k = int(0.06 * SR)
    out[k:k + len(b)] += b
    out[k:k + len(tail)] += tail[: len(out) - k]
    return out


def sfx_confirm():
    """ScanMark's attendance-recorded signature: a rising C-major bell triad + warm sub"""
    out = np.zeros(int(2.2 * SR))
    for i, (m, g) in enumerate([(84, 0.6), (88, 0.55), (91, 0.6), (96, 0.3)]):
        b = bell(midi(m), dur=1.3, idx=1.6, ratio=3.0) * g
        k = int(i * 0.065 * SR)
        out[k:k + len(b)] += b[: len(out) - k]
    out += np.pad(sub_bass(midi(48), 0.6) * exp_decay(int(0.6 * SR), 0.2) * 0.35, (0, len(out) - int(0.6 * SR)))
    return out


def sfx_flutter(dur=0.45, seed=3):
    rng = np.random.default_rng(seed)
    n = int(dur * SR)
    out = np.zeros(n + 2000)
    k = 0
    while k < n:
        f = rng.choice([1760, 2093, 2349, 2637, 3136])
        ln = int(0.018 * SR)
        tt = t_(ln)
        out[k:k + ln] += np.sign(np.sin(2 * np.pi * f * tt)) * np.exp(-tt / 0.006) * 0.25
        k += int(rng.uniform(0.016, 0.03) * SR)
    return fft_filter(out, hi=8000)


def sfx_shatter(dur=0.5):
    n = int(dur * SR)
    out = np.zeros(n + SR // 4)
    for _ in range(70):
        k = int(abs(RNG.normal(0, 0.09)) * SR)
        if k >= n:
            continue
        f = RNG.uniform(2500, 9000)
        ln = int(0.05 * SR)
        tt = t_(ln)
        out[k:k + ln] += np.sin(2 * np.pi * f * tt) * np.exp(-tt / 0.01) * RNG.uniform(0.2, 0.8)
    burst = fft_filter(RNG.standard_normal(len(out)), lo=800, hi=9000) * np.exp(-t_(len(out)) / 0.04)
    return out + burst * 0.6


def sfx_suck(dur=0.6):
    """reversed swell — pulls the ear into the cut"""
    return sfx_whoosh(dur, 6000, 500, width=1.6, peak=0.95)


# =================================================================== score

def build_music():
    mus = np.zeros((N, 2))
    beat = 0.5  # 120 bpm
    bar = 2.0

    # ---- hook: low air + drone (0–4s)
    n = int(4.4 * SR)
    drone = (np.sin(2 * np.pi * midi(33) * t_(n)) * 0.6 + additive(midi(45), n, bright=0.1, voices=2) * 0.35)
    drone *= env_adsr(n, a=0.4, d=0.2, s=0.9, r=0.8)
    place(mus, drone * 0.5, 0)
    air = fft_filter(RNG.standard_normal(n), lo=300, hi=2500) * env_adsr(n, a=1.0, s=1, r=1.0) * 0.05
    place(mus, np.stack([air, np.roll(air, 900)], 1), 0)

    # ---- problem (4–10s): A-minor drone, semitone friction, steady clock
    n = int(6.4 * SR)
    pad = pad_chord([45, 52, 57, 58], n, bright=0.15, attack=0.6, release=0.6) * 0.32
    place(mus, pan(pad, -0.15), fr(120))
    place(mus, sub_bass(midi(33), 6.2) * 0.42, fr(120))
    # roll-call tension: a rising tone while the clock is eaten (frames 224–278)
    n = int(1.9 * SR)
    u = np.linspace(0, 1, n)
    f = midi(69) * 2 ** (u * 0.9)
    rise = np.sin(2 * np.pi * np.cumsum(f) / SR) * u ** 2 * 0.09
    place(mus, pan(rise, 0.2), fr(224))
    # clock: ticks on the half-beat, accelerating slightly in beat C
    t = 4.1
    while t < 9.4:
        place(mus, sfx_tick(3400 if int(t * 2) % 2 else 2600) * 0.32, int(t * SR))
        t += 0.5 if t < 7.3 else 0.36

    # ---- solution onward: the release, in C major
    chords = {
        5: [53, 57, 60, 64], 6: [57, 60, 64, 67], 7: [55, 59, 62, 67],          # S3: Fmaj7 Am7 G
        8: [53, 57, 60, 64], 9: [57, 60, 64, 67], 10: [48, 55, 59, 64],          # S4 groove
        11: [55, 59, 62, 65], 12: [53, 57, 60, 64],
        13: [57, 60, 64, 67], 14: [53, 57, 60, 64], 15: [48, 55, 59, 64], 16: [55, 59, 62, 65],  # S5
    }
    roots = {5: 41, 6: 45, 7: 43, 8: 41, 9: 45, 10: 36, 11: 43, 12: 41, 13: 45, 14: 41, 15: 36, 16: 43}
    for b, notes in chords.items():
        start = b * bar
        n = int((bar + 1.0) * SR)
        bright = 0.3 if b < 8 else 0.45
        p = pad_chord(notes, n, bright=bright, attack=0.25 if b > 5 else 0.9, release=0.9) * 0.24
        place(mus, np.stack([p, np.roll(p, 311)], 1), int(start * SR))
        # bass on the groove sections
        if b >= 8:
            for k in range(4):
                bt = start + k * beat
                place(mus, sub_bass(midi(roots[b] - 12), 0.42) * 0.42, int(bt * SR))
        elif b >= 6:
            place(mus, sub_bass(midi(roots[b] - 12), 1.9) * 0.3, int(start * SR))
        # arpeggio: 16ths in S4/S5, 8ths in S3
        step = 0.125 if b >= 8 else 0.25
        seq = [notes[0] + 12, notes[2] + 12, notes[1] + 12, notes[3] + 12, notes[2] + 24, notes[3] + 12, notes[1] + 12, notes[2] + 12]
        k = 0
        tt = start + (0.0 if b > 5 else 1.5)
        while tt < start + bar - 1e-6:
            m = seq[k % len(seq)]
            g = 0.12 if b >= 8 else 0.1
            pl = pluck(midi(m), dur=0.32) * g * (1.0 if k % 4 == 0 else 0.7)
            place(mus, pan(pl, 0.35 if k % 2 else -0.35), int(tt * SR))
            # dotted-eighth echo
            place(mus, pan(pl * 0.35, -0.5 if k % 2 else 0.5), int((tt + 0.375) * SR))
            k += 1
            tt += step

    # drums: soft four-on-the-floor in S4 + S5 (16s–33s), hats on the off-beats
    t = 16.0
    while t < 33.4 - 1e-6:
        place(mus, kick() * 0.5, int(t * SR))
        place(mus, pan(hat(), 0.25) * 0.22, int((t + 0.25) * SR))
        if int(round(t / beat)) % 4 == 3:
            place(mus, pan(hat(open_=True), -0.2) * 0.12, int((t + 0.25) * SR))
        t += beat
    # S3 heartbeat: two soft kicks per bar under the reveal
    for t in (12.0, 13.0, 14.0, 15.0):
        place(mus, kick(f0=90) * 0.32, int(t * SR))

    # brief breath before the brand: drums drop at 33.0, riser into the hit
    # ---- finale: Cmaj9 resolve on the mark (frame 1038 = 34.6s)
    n = int(6.0 * SR)
    fin = pad_chord([48, 55, 59, 62, 64, 67], n, bright=0.5, attack=0.08, release=2.5) * 0.3
    place(mus, np.stack([fin, np.roll(fin, 433)], 1), fr(1036))
    place(mus, sub_bass(midi(36), 3.5) * exp_decay(int(3.5 * SR), 1.4) * 0.5, fr(1036))
    for i, m in enumerate([72, 76, 79, 83, 86]):
        place(mus, pan(pluck(midi(m), dur=1.2) * 0.1, (i - 2) * 0.2), fr(1068) + int(i * 0.12 * SR))

    # space for the whole score
    ir = reverb_ir(2.6, damp=6000, seed=7)
    wet = convolve(mus, ir)
    return mus * 0.8 + wet * 0.32


# ===================================================================== sfx

def build_sfx():
    s = np.zeros((N, 2))
    P = lambda sig, frame, g=1.0, p=0.0: place(s, pan(sig, p) if sig.ndim == 1 else sig, fr(frame), g)

    # S1 hook — words land, then ATTENDANCE is chased off
    P(sfx_impact(1.6, sub=46, bright=0.5), 3, 0.55)
    for f_ in (4, 10, 17):
        P(sfx_pop(260, 120, 0.12), f_, 0.35)
    P(sfx_whoosh(0.5, 2500, 400), 52, 0.22, -0.3)             # beat 1 lifts out
    P(sfx_whoosh(0.45, 600, 4000, peak=0.7), 61, 0.18)         # NOT CHASING
    P(sfx_whoosh(0.7, 5000, 600, width=1.8, peak=0.3), 64, 0.32, 0.6)   # letters fly in from the right
    P(sfx_whoosh(0.6, 800, 6000, width=1.6, peak=0.6), 98, 0.4, -0.6)   # and are chased away
    P(sfx_suck(0.55), 104, 0.25)

    # S2 problem — paper, pens, names, the clock
    P(sfx_paper(1.4, 50), 120, 0.32, 0.4)
    P(sfx_scribble(2.6), 126, 0.14, 0.2)
    P(sfx_paper(1.2, 30), 170, 0.22, -0.2)
    for i, f_ in enumerate((180, 186, 194, 200)):
        P(sfx_pop(520 - i * 30, 330, 0.11), f_, 0.2, [-0.4, 0.35, -0.6, 0.3][i])
    P(sfx_whoosh(0.7, 300, 1800, width=1.2), 208, 0.3)        # ring in
    P(sfx_shatter(0.6), 278, 0.5)
    P(sfx_suck(0.5), 282, 0.3)

    # S3 solution — order out of chaos
    P(sfx_whoosh(1.1, 6000, 700, width=1.8, peak=0.85), 300, 0.4)  # squares converge
    P(sfx_sparkle(0.9, 16, seed=1), 312, 0.18)
    P(sfx_whoosh(0.45, 900, 5000, peak=0.8), 332, 0.3, 0.2)  # check stroke
    P(sfx_impact(2.0, sub=52, bright=0.5), 347, 0.38)
    P(bell(midi(91), 2.0, 1.4, 3.0), 347, 0.1)
    P(sfx_whoosh(0.5, 500, 3000), 350, 0.15, 0.4)             # wordmark wipe
    P(sfx_whoosh(0.7, 3500, 600, peak=0.4), 372, 0.24)       # lockup leaves
    P(sfx_whoosh(0.8, 400, 2500, peak=0.6), 378, 0.3, -0.5)  # projector rises
    P(sfx_sparkle(0.9, 22, 3000, 7000, seed=2), 386, 0.14, -0.4)  # QR modules
    P(sfx_whoosh(0.8, 300, 2200, peak=0.6), 396, 0.3, 0.6)   # phone enters
    P(sfx_scan_sweep(0.95), 410, 0.3, 0.3)
    P(sfx_scan_lock(), 440, 0.5, 0.35)
    P(sfx_whoosh(0.45, 1200, 6000, width=1.8, peak=0.8), 462, 0.45, -0.5)  # whip pan

    # S4 experience
    for f_ in (474, 530, 582, 634, 714):                        # step tracker advances
        P(sfx_tick(4200), f_, 0.18)
    P(sfx_click(1.0, 2000), 508, 0.5, -0.1)                    # Start Attendance
    for f_, pp in ((530, -0.4), (582, -0.4), (634, -0.3), (728, -0.5)):
        P(sfx_whoosh(0.6, 500, 3000, width=1.5), f_, 0.26, pp)  # camera moves
    P(sfx_sparkle(0.8, 18, seed=4), 536, 0.13)                 # QR in
    for f_ in (548, 558, 568):
        P(sfx_tick(2600), f_, 0.2, 0.1)                          # 3, 2, 1
    P(sfx_flutter(0.45), 566, 0.32, 0.1)                       # QR refresh
    P(sfx_click(0.7, 1500), 590, 0.38, 0.1)                    # tap
    P(sfx_whoosh(0.3, 2000, 600, peak=0.2), 598, 0.18)         # scanner opens
    P(sfx_scan_sweep(0.7), 600, 0.16)
    P(sfx_scan_lock(), 620, 0.36)
    P(sfx_whoosh(0.5, 600, 2400), 634, 0.12, 0.5)              # panel slides
    for i, f_ in enumerate((646, 659, 672, 685)):
        P(sfx_pop(1300 + i * 140, 900 + i * 120, 0.08), f_, 0.2, 0.4)
    P(sfx_confirm(), 708, 0.42)                                # attendance recorded
    P(sfx_pop(900, 600, 0.1), 724, 0.2)                        # banner
    P(sfx_pop(1400, 1000, 0.1), 742, 0.3, 0.2)                 # the new row lands
    P(sfx_sparkle(0.4, 6, 3500, 6500, seed=5), 744, 0.12, 0.2)

    # S5 value — three statements
    for f_ in (776, 856, 926):   # S5 beats (scene clock offset: film = 780 + local)
        P(sfx_whoosh(0.5, 3000, 500, peak=0.3), f_ - 4, 0.22, -0.3)
        P(sfx_impact(1.2, sub=60, bright=0.35), f_ + 2, 0.22)
    P(sfx_click(0.8, 1800), 816, 0.35, 0.5)                    # CSV
    P(sfx_pop(1000, 700, 0.12), 822, 0.25, 0.5)
    P(sfx_sparkle(1.2, 34, 2500, 5500, seed=6), 870, 0.13, 0.4)  # the room checks in
    for i in range(4):
        P(sfx_pop(1200 + i * 90, 800, 0.08), 952 + i * 5, 0.16, 0.5)

    # S6 brand
    P(sfx_riser(1.3), 988, 0.3)
    P(sfx_sparkle(1.0, 20, seed=8), 1004, 0.15)
    P(sfx_whoosh(0.5, 900, 5000, peak=0.85), 1024, 0.32)
    P(sfx_impact(3.0, sub=44, bright=0.6), 1037, 0.5)
    P(bell(midi(96), 2.6, 1.2, 3.0), 1038, 0.09)
    P(sfx_whoosh(0.9, 400, 2500, peak=0.5), 1036, 0.18)        # title tracking in
    P(sfx_pop(700, 500, 0.12), 1100, 0.14)                    # CTA
    P(sfx_sparkle(0.8, 10, 4000, 8000, seed=9), 1122, 0.1)     # light sweep

    ir = reverb_ir(1.6, damp=7000, seed=3)
    return s * 0.85 + convolve(s, ir) * 0.22


# ====================================================================== vo

def read_wav_mono(path):
    tmp = path + '.48k.raw'
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-i', path, '-ac', '1', '-ar', str(SR), '-f', 'f32le', tmp], check=True)
    x = np.fromfile(tmp, dtype=np.float32).astype(np.float64)
    os.remove(tmp)
    return x


def build_vo():
    meta = json.load(open(os.path.join(ROOT, 'src', 'vo.json')))
    v = np.zeros((N, 2))
    for line in meta['vo']:
        x = read_wav_mono(os.path.join(ROOT, 'audio', 'source', line['file']))
        # gentle presence lift and a touch of air, nothing more
        x = x + 0.25 * fft_filter(x, lo=2500, hi=9000)
        place(v, x, fr(line['startFrame']), 1.0)
    room = reverb_ir(0.9, damp=5000, seed=11)
    return v + convolve(v, room) * 0.06


def duck_envelope(vo, depth_db=-7.0, attack=0.06, release=0.35):
    level = np.abs(vo).max(axis=1)
    hop = 480
    frames = level[: len(level) // hop * hop].reshape(-1, hop).max(axis=1)
    active = (frames > 0.02).astype(float)
    env = np.zeros_like(active)
    a = 1 - np.exp(-hop / (attack * SR))
    r = 1 - np.exp(-hop / (release * SR))
    for i in range(len(active)):
        prev = env[i - 1] if i else 0
        env[i] = prev + (active[i] - prev) * (a if active[i] > prev else r)
    g = db(depth_db) ** env
    g = np.repeat(g, hop)
    return np.pad(g, (0, len(vo) - len(g)), constant_values=1.0)


# ================================================================= master

# mix levels (dB) — checked by tools/vo_separation.py
MUSIC_DB, MUSIC_DUCK_DB = -6.0, -11.0
SFX_DB, SFX_DUCK_DB = -2.0, -7.0
VO_DB = 1.5


def write_wav(path, x):
    x = np.clip(x, -1, 1)
    pcm = (x * 32767).astype('<i2')
    with wave.open(path, 'wb') as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(pcm.tobytes())


def soft_limit(x, ceiling=0.89):
    return np.tanh(x / ceiling) * ceiling


def loudnorm(src, dst, target=-14.0):
    """two-pass EBU R128 normalisation with ffmpeg; true peak ≤ -1 dBTP"""
    first = subprocess.run(
        ['ffmpeg', '-hide_banner', '-i', src, '-af', f'loudnorm=I={target}:TP=-1.0:LRA=11:print_format=json', '-f', 'null', '-'],
        capture_output=True, text=True,
    ).stderr
    m = json.loads(first[first.rindex('{'): first.rindex('}') + 1])
    af = (
        f"loudnorm=I={target}:TP=-1.0:LRA=11:measured_I={m['input_i']}:measured_TP={m['input_tp']}:"
        f"measured_LRA={m['input_lra']}:measured_thresh={m['input_thresh']}:offset={m['target_offset']}:linear=true"
    )
    subprocess.run(['ffmpeg', '-v', 'error', '-y', '-i', src, '-af', af, '-ar', str(SR), '-c:a', 'pcm_s16le', dst], check=True)


def main():
    out = os.path.join(ROOT, 'audio', 'out')
    pub = os.path.join(ROOT, 'public', 'audio')
    os.makedirs(out, exist_ok=True)
    os.makedirs(pub, exist_ok=True)

    print('score…')
    music = build_music()
    print('sound design…')
    sfx = build_sfx()
    print('narration…')
    vo = build_vo()

    # fade the very end with the picture
    tail = np.ones(N)
    tail[fr(1186):] = np.linspace(1, 0, N - fr(1186)) ** 1.5
    music *= tail[:, None]
    sfx *= tail[:, None]

    write_wav(os.path.join(out, 'music.wav'), music * 0.7)
    write_wav(os.path.join(out, 'sfx.wav'), sfx * 0.7)
    write_wav(os.path.join(out, 'vo.wav'), vo * 0.7)

    # Narration sits ~12-15 dB over the bed: the score ducks hard under every
    # line and the sound design steps back a little so no hit masks a word.
    duck = duck_envelope(vo, depth_db=MUSIC_DUCK_DB)[:, None]
    sfx_duck = duck_envelope(vo, depth_db=SFX_DUCK_DB)[:, None]
    master = soft_limit(music * db(MUSIC_DB) * duck + sfx * db(SFX_DB) * sfx_duck + vo * db(VO_DB))
    nonarr = soft_limit(music * db(-2.5) + sfx * db(-1.5))

    for name, mix in (('mix_master', master), ('mix_nonarration', nonarr)):
        raw = os.path.join(out, name + '.raw.wav')
        write_wav(raw, mix * 0.8)
        loudnorm(raw, os.path.join(pub, name + '.wav'))
        os.remove(raw)
        print('wrote', name)


if __name__ == '__main__':
    main()
