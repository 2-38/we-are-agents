# Outline "WeAreAgents" in Geist Semibold (wght 600) with GPOS pair kerning and -0.02em tracking,
# then build the Talk / Decide lockup SVGs. Usage: python build.py <Geist-Variable.woff2> <outdir>
import sys, io
from fontTools.ttLib import TTFont
from fontTools.varLib import instancer
from fontTools.pens.svgPathPen import SVGPathPen
from fontTools.pens.transformPen import TransformPen
from fontTools.pens.boundsPen import BoundsPen

src, out = sys.argv[1], sys.argv[2]
font = instancer.instantiateVariableFont(TTFont(src), {"wght": 600})
upm = font["head"].unitsPerEm
cmap = font.getBestCmap(); gs = font.getGlyphSet(); hmtx = font["hmtx"]
TEXT = "WeAreAgents"; F = 16.0; TRACK = -0.02 * F
names = [cmap[ord(c)] for c in TEXT]

def pair_kern(a, b):
    gpos = font["GPOS"].table; total = 0
    for li in gpos.FeatureList.FeatureRecord:
        if li.FeatureTag != "kern": continue
        for idx in li.Feature.LookupListIndex:
            lk = gpos.LookupList.Lookup[idx]
            for st in lk.SubTable:
                t = lk.LookupType
                if t == 9: st, t = st.ExtSubTable, st.ExtensionLookupType
                if t != 2 or a not in st.Coverage.glyphs: continue
                if st.Format == 1:
                    ps = st.PairSet[st.Coverage.glyphs.index(a)]
                    for r in ps.PairValueRecord:
                        if r.SecondGlyph == b and r.Value1: return getattr(r.Value1, "XAdvance", 0) or 0
                else:
                    c1 = st.ClassDef1.classDefs.get(a, 0); c2 = st.ClassDef2.classDefs.get(b, 0)
                    v = st.Class1Record[c1].Class2Record[c2].Value1
                    if v and getattr(v, "XAdvance", 0): return v.XAdvance
    return total

s = F / upm; x = 0.0; parts = []; bb = [1e9, 1e9, -1e9, -1e9]
for i, n in enumerate(names):
    pen = SVGPathPen(gs)
    tp = TransformPen(pen, (s, 0, 0, -s, x, 0)); gs[n].draw(tp)
    parts.append(pen.getCommands())
    bp = BoundsPen(gs); gs[n].draw(TransformPen(bp, (s, 0, 0, -s, x, 0)))
    if bp.bounds:
        x0, y0, x1, y1 = bp.bounds; bb = [min(bb[0], x0), min(bb[1], y0), max(bb[2], x1), max(bb[3], y1)]
    adv = hmtx[n][0] * s
    if i + 1 < len(names): adv += pair_kern(n, names[i + 1]) * s + TRACK
    x += adv
text_d = " ".join(parts)
# Mark: 24-unit box drawn at 1.02 em, centred 0.355 em above the baseline; gap 0.34 em.
box = 1.02 * F; k = box / 24; gap = 0.34 * F; cy = -0.355 * F; top = cy - box / 2
def mark(ink, accent, ox):
    t = lambda px, py: (ox + px * k, top + py * k)
    def fmt(v): return f"{v:.2f}".rstrip("0").rstrip(".")
    a = t(11, 1.75); b = t(11, 22.25); r = 10.25 * k
    half = f"M{fmt(a[0])} {fmt(a[1])}V{fmt(b[1])}A{fmt(r)} {fmt(r)} 0 0 1 {fmt(a[0])} {fmt(a[1])}Z"
    p0 = t(13, 2); p1 = t(23, 22)
    block = f"M{fmt(p0[0])} {fmt(p0[1])}H{fmt(p1[0])}V{fmt(p1[1])}H{fmt(p0[0])}Z"
    return half, block
mx0 = 0.0; tx = mx0 + 23 * k + gap  # visible mark ends at unit 23
y0 = min(top + 1.75 * k, bb[1]); y1 = max(top + 22.25 * k, bb[3])
W = tx + bb[2]; pad = 0.0
def svg(ink, accent, with_text=True):
    half, block = mark(ink, accent, mx0)
    body = f"<path fill='{ink}' d='{half}'/><path fill='{accent}' d='{block}'/>"
    if with_text: body += f"<path fill='{ink}' transform='translate({tx:.2f} 0)' d='{text_d}'/>"
    vb = f"0 {y0:.2f} {W:.2f} {y1 - y0:.2f}"
    return f"<svg xmlns='http://www.w3.org/2000/svg' viewBox='{vb}'>{body}</svg>"
for name, ink, acc in [("lockup-light", "#171717", "#2A32E2"), ("lockup-dark", "#EDEDED", "#6E76FF")]:
    open(f"{out}/{name}.svg", "w").write(svg(ink, acc))
print(f"viewBox width {W:.2f} height {y1 - y0:.2f} ratio {W / (y1 - y0):.4f} text_x {tx:.2f}")
