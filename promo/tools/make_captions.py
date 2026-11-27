"""Write SRT and WebVTT narration captions from src/vo.json (the same timing the mix uses)."""
import json, os
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
vo = json.load(open(os.path.join(ROOT, 'src', 'vo.json')))
fps = vo['fps']
def ts(sec, sep):
    ms = int(round(sec * 1000)); h, ms = divmod(ms, 3600000); m, ms = divmod(ms, 60000); s, ms = divmod(ms, 1000)
    return f'{h:02}:{m:02}:{s:02}{sep}{ms:03}'
cues = []
for l in vo['vo']:
    a = l['startFrame'] / fps - 0.05
    b = l['startFrame'] / fps + l['durationSec'] + 0.15
    cues.append((max(0, a), b, l['text']))
# never overlap
cues = [(a, min(b, cues[i + 1][0] - 0.02) if i + 1 < len(cues) else b, t) for i, (a, b, t) in enumerate(cues)]
os.makedirs(os.path.join(ROOT, 'deliverables', 'captions'), exist_ok=True)
with open(os.path.join(ROOT, 'deliverables', 'captions', 'scanmark-promo.en.srt'), 'w') as f:
    for i, (a, b, t) in enumerate(cues, 1):
        f.write(f'{i}\n{ts(a, ",")} --> {ts(b, ",")}\n{t}\n\n')
with open(os.path.join(ROOT, 'deliverables', 'captions', 'scanmark-promo.en.vtt'), 'w') as f:
    f.write('WEBVTT\n\n')
    for a, b, t in cues:
        f.write(f'{ts(a, ".")} --> {ts(b, ".")}\n{t}\n\n')
print(len(cues), 'cues')
