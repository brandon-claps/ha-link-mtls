"""Draw icon.png (128x128) and logo.png (250x100) without any image library: a padlock on HA blue."""
import struct
import zlib
from pathlib import Path

BLUE = (3, 169, 244)
WHITE = (255, 255, 255)


def png(path, w, h, pixel):
    rows = b"".join(b"\0" + bytes(c for x in range(w) for c in pixel(x, y)) for y in range(h))
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d) & 0xFFFFFFFF)
    data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", w, h, 8, 6, 0, 0, 0))
    data += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
    Path(path).write_bytes(data)


def lock(x, y, cx, cy, s):
    """True where the padlock is, centred at (cx, cy), scale s (body width)."""
    bx0, bx1, by0, by1 = cx - s / 2, cx + s / 2, cy - s * 0.05, cy + s * 0.6
    if bx0 <= x <= bx1 and by0 <= y <= by1:
        kx, ky = cx, cy + s * 0.22
        if (x - kx) ** 2 + (y - ky) ** 2 <= (s * 0.09) ** 2 or (abs(x - kx) <= s * 0.04 and ky <= y <= ky + s * 0.2):
            return False  # keyhole
        return True
    r_out, r_in = s * 0.36, s * 0.22
    d2 = (x - cx) ** 2 + (y - by0) ** 2
    return y <= by0 and r_in ** 2 <= d2 <= r_out ** 2


def rounded(x, y, w, h, r):
    dx = max(r - x, 0, x - (w - 1 - r))
    dy = max(r - y, 0, y - (h - 1 - r))
    return dx * dx + dy * dy <= r * r


def icon(x, y):
    if not rounded(x, y, 128, 128, 24):
        return (0, 0, 0, 0)
    return (*WHITE, 255) if lock(x, y, 64, 62, 56) else (*BLUE, 255)


def logo(x, y):
    if not rounded(x, y, 250, 100, 18):
        return (0, 0, 0, 0)
    return (*WHITE, 255) if lock(x, y, 125, 48, 44) else (*BLUE, 255)


here = Path(__file__).resolve().parent.parent / "link_mtls"
png(here / "icon.png", 128, 128, icon)
png(here / "logo.png", 250, 100, logo)
print("ok")
