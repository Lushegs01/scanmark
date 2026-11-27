"""Contact sheet: python tools/sheet.py out.png cols thumbW img1 img2 ...  (labels each tile with its frame)"""
import sys, re
from PIL import Image, ImageDraw, ImageFont
out, cols, tw, *files = sys.argv[1:]
cols, tw = int(cols), int(tw)
ims = [Image.open(f).convert('RGB') for f in files]
th = int(tw * ims[0].height / ims[0].width)
rows = (len(ims) + cols - 1) // cols
sheet = Image.new('RGB', (cols * tw, rows * (th + 26)), (12, 12, 12))
try:
    font = ImageFont.truetype('/usr/share/fonts/truetype/jetbrains-mono/JetBrainsMono-Bold.ttf', 16)
except Exception:
    font = None
d = ImageDraw.Draw(sheet)
for i, (f, im) in enumerate(zip(files, ims)):
    x, y = (i % cols) * tw, (i // cols) * (th + 26)
    sheet.paste(im.resize((tw, th), Image.LANCZOS), (x, y + 26))
    m = re.search(r'-(\d{4})\.png$', f)
    fr = int(m.group(1)) if m else 0
    d.text((x + 8, y + 4), f'f{fr}  {fr/30:05.2f}s', fill=(255, 215, 0), font=font)
sheet.save(out)
