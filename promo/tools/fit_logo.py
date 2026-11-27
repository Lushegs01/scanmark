"""Fit the ScanMark logo's checkmark polyline so the film can draw the real mark as vectors."""
from PIL import Image, ImageDraw
import numpy as np, json, sys
im=Image.open(sys.argv[1]).convert('RGBA')
bg=Image.new('RGBA',im.size,(255,255,255,255)); bg.alpha_composite(im); A=np.array(bg.convert('L'))<128
import itertools
def sample():
    return [''.join('#' if A[int(Y0+(j+.5)*m),int(X0+(i+.5)*m)] else '.' for i in range(21)) for j in range(21)]
def gridscore(X0,Y0,S):
    m=S/21; img=Image.new('L',(512,481),255); d=ImageDraw.Draw(img)
    g=[''.join('#' if A[int(Y0+(j+.5)*m),int(X0+(i+.5)*m)] else '.' for i in range(21)) for j in range(21)]
    for j,r in enumerate(g):
        for i,ch in enumerate(r):
            if ch=='#': d.rectangle([X0+i*m,Y0+j*m,X0+(i+1)*m-1,Y0+(j+1)*m-1],fill=0)
    B=np.array(img)<128
    return (A[:, :400]^B[:, :400])[200:,:].sum()  # lower-left: few check pixels
X0,Y0,S=min(itertools.product(range(99,106),range(83,90),range(305,316)),key=lambda t:gridscore(*t))
m=S/21
grid=sample()
def render(p):
    p1x,p1y,p2x,p2y,p3x,p3y,w,gap=p
    img=Image.new('L',(512,481),255); d=ImageDraw.Draw(img)
    for j,r in enumerate(grid):
        for i,ch in enumerate(r):
            if ch=='#': d.rectangle([X0+i*m,Y0+j*m,X0+(i+1)*m-1,Y0+(j+1)*m-1],fill=0)
    def stroke(width,col):
        d.line([(p1x,p1y),(p2x,p2y),(p3x,p3y)],fill=col,width=int(round(width)),joint='curve')
        for q in ((p1x,p1y),(p3x,p3y)): d.ellipse([q[0]-width/2,q[1]-width/2,q[0]+width/2,q[1]+width/2],fill=col)
    stroke(w+2*gap,255); stroke(w,0)
    return np.array(img)<128
p=[148,226,222,308,408,96,50,12]
err=lambda p:(A^render(p)).sum()
best=err(p)
for step in (8,4,2,1):
    improved=True
    while improved:
        improved=False
        for k in range(len(p)):
            for dlt in (-step,step):
                q=p.copy(); q[k]+=dlt; e=err(q)
                if e<best: best,p,improved=e,q,True
print(json.dumps({'grid':grid,'origin':[X0,Y0],'size':S,'check':p[:6],'width':p[6],'gap':p[7],'err':int(best),'dark':int(A.sum())}))
