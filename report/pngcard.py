"""Zero-dependency 1200x630 PNG OpenGraph card generator (pure Python zlib + struct).

Renders a clean dark-navy card with accent bar and crisp 5x7 bitmap text so every generated report
page has a real local subject-led OG image without external fonts, Pillow or Chrome.
"""
import struct
import zlib

FONT = {
    " ": ["00000"] * 7,
    "A": ["01110", "10001", "10001", "11111", "10001", "10001", "10001"],
    "B": ["11110", "10001", "10001", "11110", "10001", "10001", "11110"],
    "C": ["01110", "10001", "10000", "10000", "10000", "10001", "01110"],
    "D": ["11110", "10001", "10001", "10001", "10001", "10001", "11110"],
    "E": ["11111", "10000", "10000", "11110", "10000", "10000", "11111"],
    "F": ["11111", "10000", "10000", "11110", "10000", "10000", "10000"],
    "G": ["01110", "10001", "10000", "10111", "10001", "10001", "01111"],
    "H": ["10001", "10001", "10001", "11111", "10001", "10001", "10001"],
    "I": ["01110", "00100", "00100", "00100", "00100", "00100", "01110"],
    "J": ["00111", "00010", "00010", "00010", "10010", "10010", "01100"],
    "K": ["10001", "10010", "10100", "11000", "10100", "10010", "10001"],
    "L": ["10000", "10000", "10000", "10000", "10000", "10000", "11111"],
    "M": ["10001", "11011", "10101", "10101", "10001", "10001", "10001"],
    "N": ["10001", "11001", "10101", "10011", "10001", "10001", "10001"],
    "O": ["01110", "10001", "10001", "10001", "10001", "10001", "01110"],
    "P": ["11110", "10001", "10001", "11110", "10000", "10000", "10000"],
    "Q": ["01110", "10001", "10001", "10001", "10101", "10010", "01101"],
    "R": ["11110", "10001", "10001", "11110", "10100", "10010", "10001"],
    "S": ["01111", "10000", "10000", "01110", "00001", "00001", "11110"],
    "T": ["11111", "00100", "00100", "00100", "00100", "00100", "00100"],
    "U": ["10001", "10001", "10001", "10001", "10001", "10001", "01110"],
    "V": ["10001", "10001", "10001", "10001", "10001", "01010", "00100"],
    "W": ["10001", "10001", "10001", "10101", "10101", "10101", "01010"],
    "X": ["10001", "10001", "01010", "00100", "01010", "10001", "10001"],
    "Y": ["10001", "10001", "01010", "00100", "00100", "00100", "00100"],
    "Z": ["11111", "00001", "00010", "00100", "01000", "10000", "11111"],
    "0": ["01110", "10001", "10011", "10101", "11001", "10001", "01110"],
    "1": ["00100", "01100", "00100", "00100", "00100", "00100", "01110"],
    "2": ["01110", "10001", "00001", "00010", "00100", "01000", "11111"],
    "3": ["11110", "00001", "00001", "01110", "00001", "00001", "11110"],
    "4": ["00010", "00110", "01010", "10010", "11111", "00010", "00010"],
    "5": ["11111", "10000", "11110", "00001", "00001", "10001", "01110"],
    "6": ["00110", "01000", "10000", "11110", "10001", "10001", "01110"],
    "7": ["11111", "00001", "00010", "00100", "01000", "01000", "01000"],
    "8": ["01110", "10001", "10001", "01110", "10001", "10001", "01110"],
    "9": ["01110", "10001", "10001", "01111", "00001", "00010", "01100"],
    "-": ["00000", "00000", "00000", "11111", "00000", "00000", "00000"],
    ":": ["00000", "00100", "00100", "00000", "00100", "00100", "00000"],
    ".": ["00000", "00000", "00000", "00000", "00000", "00100", "00100"],
    "/": ["00001", "00010", "00010", "00100", "01000", "01000", "10000"],
    "(": ["00010", "00100", "01000", "01000", "01000", "00100", "00010"],
    ")": ["01000", "00100", "00010", "00010", "00010", "00100", "01000"],
    "#": ["01010", "01010", "11111", "01010", "11111", "01010", "01010"],
    "=": ["00000", "00000", "11111", "00000", "11111", "00000", "00000"],
    ">": ["10000", "01000", "00100", "00010", "00100", "01000", "10000"],
    "+": ["00000", "00100", "00100", "11111", "00100", "00100", "00000"],
}


def _chunk(tag, data):
    return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF)


def png_bytes(width, height, rgb_pixels_bytearray):
    """Encode RGB pixel buffer as PNG bytes in memory (no filesystem writes)."""
    stride = width * 3
    raw = bytearray()
    for y in range(height):
        raw.append(0)  # filter type 0
        raw.extend(rgb_pixels_bytearray[y * stride:(y + 1) * stride])
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(bytes(raw), 6)) + _chunk(b"IEND", b"")


def write_png(path, width, height, rgb_pixels_bytearray):
    """rgb_pixels_bytearray: flat bytes of length width*height*3."""
    with open(path, "wb") as f:
        f.write(png_bytes(width, height, rgb_pixels_bytearray))


def draw_text(buf, W, H, x0, y0, text, scale, color):
    cx = x0
    for ch in text.upper():
        glyph = FONT.get(ch, FONT[" "])
        for gy, row in enumerate(glyph):
            for gx, bit in enumerate(row):
                if bit == "1":
                    for dy in range(scale):
                        for dx in range(scale):
                            px = cx + gx * scale + dx
                            py = y0 + gy * scale + dy
                            if 0 <= px < W and 0 <= py < H:
                                idx = (py * W + px) * 3
                                buf[idx] = color[0]
                                buf[idx + 1] = color[1]
                                buf[idx + 2] = color[2]
        cx += 6 * scale


def wrap_text(text, max_chars):
    words = text.split()
    lines = []
    cur = ""
    for w in words:
        if len(cur) + len(w) + (1 if cur else 0) <= max_chars:
            cur = (cur + " " + w).strip()
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def _render_card_buf(kicker, title, subtitle="", accent=(56, 189, 248)):
    W, H = 1200, 630
    bg = (11, 18, 32)
    buf = bytearray(bg) * (W * H)
    for y in range(H):
        for x in range(18):
            idx = (y * W + x) * 3
            buf[idx:idx + 3] = bytes(accent)
    for y in range(6):
        for x in range(W):
            idx = (y * W + x) * 3
            buf[idx:idx + 3] = bytes(accent)
    draw_text(buf, W, H, 56, 60, kicker[:48], 4, accent)
    tlines = wrap_text(title, 22)[:4]
    ty = 150
    for ln in tlines:
        draw_text(buf, W, H, 56, ty, ln, 8, (248, 250, 252))
        ty += 76
    slines = wrap_text(subtitle, 54)[:3]
    sy = 490 if len(tlines) <= 3 else 505
    for ln in slines:
        draw_text(buf, W, H, 56, min(sy, 570), ln, 3, (148, 163, 184))
        sy += 32
    return W, H, buf


def make_og_card(path, kicker, title, subtitle="", accent=(56, 189, 248)):
    """Write a 1200x630 subject-led PNG card to disk (static exports)."""
    W, H, buf = _render_card_buf(kicker, title, subtitle, accent)
    write_png(path, W, H, buf)
    return path


def og_card_bytes(kicker, title, subtitle="", accent=(56, 189, 248)):
    """Return 1200x630 subject-led PNG bytes in memory (live coordinator dashboard — no disk writes)."""
    W, H, buf = _render_card_buf(kicker, title, subtitle, accent)
    return png_bytes(W, H, buf)
