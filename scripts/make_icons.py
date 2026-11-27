#!/usr/bin/env python3
"""Generate simple Mullvad-inspired PNG icons with no third-party deps."""
import math
import struct
import zlib
from pathlib import Path

BG = (20, 20, 20)
YELLOW = (255, 213, 46)
WHITE = (245, 245, 245)
OUT = Path(__file__).resolve().parent.parent / "extension" / "icons"


def rounded_rect(x, y, w, h, r):
    def inside(px, py):
        if px < x or py < y or px > x + w or py > y + h:
            return False
        cx = min(max(px, x + r), x + w - r)
        cy = min(max(py, y + r), y + h - r)
        return (px - cx) ** 2 + (py - cy) ** 2 <= r * r
    return inside


def shield(px, py, s):
    """Shield polygon centered in a 1x1 box, scaled to size s."""
    # Coordinates in a 0..1 design space, y down.
    pts = [
        (0.50, 0.08), (0.86, 0.24), (0.83, 0.62),
        (0.50, 0.92), (0.17, 0.62), (0.14, 0.24),
    ]
    poly = [(x * s, y * s) for x, y in pts]

    def inside(ax, ay):
        c = False
        j = len(poly) - 1
        for i in range(len(poly)):
            xi, yi = poly[i]
            xj, yj = poly[j]
            if ((yi > ay) != (yj > ay)) and (
                ax < (xj - xi) * (ay - yi) / (yj - yi) + xi
            ):
                c = not c
            j = i
        return c

    return inside(px, py)


def in_m(px, py, s):
    # Letter M as three thick strokes, in 0..1 design space.
    x0, x1 = 0.34 * s, 0.66 * s
    y0, y1 = 0.38 * s, 0.70 * s
    t = 0.075 * s

    def seg(ax, ay, bx, by):
        dx, dy = bx - ax, by - ay
        L2 = dx * dx + dy * dy
        if L2 == 0:
            return (px - ax) ** 2 + (py - ay) ** 2 <= (t / 2) ** 2
        u = max(0, min(1, ((px - ax) * dx + (py - ay) * dy) / L2))
        cx, cy = ax + u * dx, ay + u * dy
        return (px - cx) ** 2 + (py - cy) ** 2 <= (t / 2) ** 2

    left = seg(x0, y1, x0, y0)
    right = seg(x1, y1, x1, y0)
    mid = seg(x0, y0, (x0 + x1) / 2, 0.52 * s) or seg(
        (x0 + x1) / 2, 0.52 * s, x1, y0
    )
    return left or right or mid


def render(size):
    ss = 4
    W = size * ss
    bg = rounded_rect(W * 0.06, W * 0.06, W * 0.88, W * 0.88, W * 0.20)
    # Center the shield inside with padding.
    pad = W * 0.14
    rows = []
    for y in range(size):
        row = bytearray()
        for x in range(size):
            acc = [0, 0, 0, 0]
            for sy in range(ss):
                for sx in range(ss):
                    px, py = x * ss + sx + 0.5, y * ss + sy + 0.5
                    # Background
                    r, g, b, a = BG[0], BG[1], BG[2], 255
                    if bg(px, py):
                        if shield(px - pad, py - pad, W - 2 * pad):
                            if in_m(px - pad, py - pad, W - 2 * pad):
                                r, g, b = BG
                            else:
                                r, g, b = YELLOW
                        else:
                            r, g, b = BG
                    else:
                        a = 0
                    acc[0] += r
                    acc[1] += g
                    acc[2] += b
                    acc[3] += a
            n = ss * ss
            row.extend(
                bytes(
                    [
                        acc[0] // n,
                        acc[1] // n,
                        acc[2] // n,
                        acc[3] // n,
                    ]
                )
            )
        rows.append(bytes(row))

    raw = b"".join(b"\x00" + r for r in rows)

    def chunk(tag, data):
        return (
            struct.pack(">I", len(data))
            + tag
            + data
            + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)
        )

    png = (
        b"\x89PNG\r\n\x1a\n"
        + chunk(
            b"IHDR",
            struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0),
        )
        + chunk(b"IDAT", zlib.compress(raw, 9))
        + chunk(b"IEND", b"")
    )
    return png


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    for size in (16, 48, 128):
        (OUT / f"icon{size}.png").write_bytes(render(size))
        print("wrote", OUT / f"icon{size}.png")


if __name__ == "__main__":
    main()
