#!/usr/bin/env python3
"""Erzeugt src/mapdata_fine.rs: Natural Earth 50m (Public Domain), in Kacheln zu 10 Grad geschnitten.
Aufruf: gen_mapdata_fine.py ne_50m_land.geojson ne_50m_admin_0_boundary_lines_land.geojson > src/mapdata_fine.rs
Einheit der Pfade: 0,05 Grad. x = (Laenge + 180) * 20, y = (84 - Breite) * 20. Der Renderer skaliert mit 0,25."""
import json, sys

K = 20            # Einheiten je Grad
T = 10 * K        # Kachelgroesse
YMAX = (84 + 58) * K
XMAX = 360 * K
EPS = 0.9


def proj(c):
    lo, la = c[0], c[1]
    return ((lo + 180) * K, (84 - la) * K)


def rdp(pts, eps):
    if len(pts) < 3:
        return pts
    keep = [False] * len(pts)
    keep[0] = keep[-1] = True
    st = [(0, len(pts) - 1)]
    while st:
        a, b = st.pop()
        ax, ay = pts[a]; bx, by = pts[b]
        dx, dy = bx - ax, by - ay
        n = (dx * dx + dy * dy) ** 0.5 or 1e-9
        m, mi = -1, -1
        for i in range(a + 1, b):
            d = abs(dy * (pts[i][0] - ax) - dx * (pts[i][1] - ay)) / n
            if d > m:
                m, mi = d, i
        if m > eps:
            keep[mi] = True
            st += [(a, mi), (mi, b)]
    return [p for p, k in zip(pts, keep) if k]


def clip_poly(pts, x0, y0, x1, y1):
    def edge(pts, inside, inter):
        out = []
        for i, p in enumerate(pts):
            q = pts[i - 1]
            if inside(p):
                if not inside(q):
                    out.append(inter(q, p))
                out.append(p)
            elif inside(q):
                out.append(inter(q, p))
        return out
    def ix(x):
        return lambda a, b: (x, a[1] + (b[1] - a[1]) * (x - a[0]) / (b[0] - a[0]))
    def iy(y):
        return lambda a, b: (a[0] + (b[0] - a[0]) * (y - a[1]) / (b[1] - a[1]), y)
    for ins, it in ((lambda p: p[0] >= x0, ix(x0)), (lambda p: p[0] <= x1, ix(x1)),
                    (lambda p: p[1] >= y0, iy(y0)), (lambda p: p[1] <= y1, iy(y1))):
        if not pts:
            return []
        pts = edge(pts, ins, it)
    return pts


def clip_seg(a, b, x0, y0, x1, y1):
    t0, t1 = 0.0, 1.0
    dx, dy = b[0] - a[0], b[1] - a[1]
    for p, q in ((-dx, a[0] - x0), (dx, x1 - a[0]), (-dy, a[1] - y0), (dy, y1 - a[1])):
        if p == 0:
            if q < 0:
                return None
        else:
            r = q / p
            if p < 0:
                if r > t1: return None
                t0 = max(t0, r)
            else:
                if r < t0: return None
                t1 = min(t1, r)
    return ((a[0] + t0 * dx, a[1] + t0 * dy), (a[0] + t1 * dx, a[1] + t1 * dy))


def clip_line(pts, rect, closed):
    if closed:
        pts = pts + [pts[0]]
    out, cur = [], []
    for a, b in zip(pts, pts[1:]):
        s = clip_seg(a, b, *rect)
        if s is None:
            if len(cur) > 1: out.append(cur)
            cur = []
            continue
        if cur and (abs(cur[-1][0] - s[0][0]) > 1e-6 or abs(cur[-1][1] - s[0][1]) > 1e-6):
            if len(cur) > 1: out.append(cur)
            cur = []
        if not cur:
            cur.append(s[0])
        cur.append(s[1])
    if len(cur) > 1:
        out.append(cur)
    return out


def enc(lines, closed):
    d = []
    for pts in lines:
        q = [(round(x), round(y)) for x, y in pts]
        o = [q[0]]
        for p in q[1:]:
            if p != o[-1]:
                o.append(p)
        if len(o) < (3 if closed else 2):
            continue
        s = f"M{o[0][0]} {o[0][1]}l"
        prev = o[0]
        rel = []
        for p in o[1:]:
            rel.append(f"{p[0]-prev[0]} {p[1]-prev[1]}")
            prev = p
        s += " ".join(rel).replace(" -", "-")
        d.append(s + ("z" if closed else ""))
    return "".join(d)


def rings_of(g):
    t, c = g["type"], g["coordinates"]
    polys = [c] if t == "Polygon" else c if t == "MultiPolygon" else []
    for poly in polys:
        for r in poly:
            yield r


def lines_of(g):
    t, c = g["type"], g["coordinates"]
    if t == "LineString": yield c
    elif t == "MultiLineString":
        yield from c


def main():
    land = json.load(open(sys.argv[1]))
    bord = json.load(open(sys.argv[2]))
    rings = []
    for f in land["features"]:
        for r in rings_of(f["geometry"]):
            p = rdp([proj(c) for c in r][:-1], EPS)
            if len(p) >= 3:
                rings.append([(x, min(y, YMAX)) for x, y in p])
    blines = []
    for f in bord["features"]:
        for l in lines_of(f["geometry"]):
            p = rdp([proj(c) for c in l], EPS)
            if len(p) >= 2:
                blines.append(p)
    tiles = []
    for ty in range(0, YMAX // T + (1 if YMAX % T else 0)):
        for tx in range(XMAX // T):
            rect = (tx * T, ty * T, (tx + 1) * T, (ty + 1) * T)
            fill = enc([c for r in rings for c in [clip_poly(r, *rect)] if len(c) >= 3], True)
            # Kuestenlinie: nicht entlang der Schnitte und nicht entlang des Kartenrands (y = YMAX)
            coast = enc([l for r in rings for l in clip_line(r, rect, True)
                         if not all(abs(p[1] - YMAX) < 1e-6 for p in l)], False)
            border = enc([l for b in blines for l in clip_line(b, rect, False)], False)
            if fill or coast or border:
                tiles.append((tx, ty, fill, coast, border))
    print("//! Feine Kartendaten (Natural Earth 50m, Public Domain), in Kacheln zu 10 Grad. Erzeugt mit tools/gen_mapdata_fine.py, nicht von Hand ändern.")
    print("//! Einheit: 0,05 Grad. x = (Länge + 180) * 20, y = (84 - Breite) * 20.")
    print("/// (Kachel-x, Kachel-y, Land, Küste, Grenzen)")
    print("pub static TILES: &[(u8, u8, &str, &str, &str)] = &[")
    for tx, ty, f, c, b in tiles:
        print(f'    ({tx}, {ty}, "{f}", "{c}", "{b}"),')
    print("];")


main()
