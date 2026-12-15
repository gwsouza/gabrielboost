"""Gera assets/gsboost.ico — monograma "GS" vermelho neon com brilho,
fundo preto, múltiplos tamanhos (16..256). Só biblioteca padrão.

Uso: python assets/make_icon.py
O .ico é gerado na fábrica (CI) antes do PyInstaller, então não precisa
versionar o binário. As entradas do ICO são PNG (suportado desde o Vista
e pelo PyInstaller).
"""
import struct
import zlib
from pathlib import Path

SIZES = (16, 24, 32, 48, 64, 128, 256)
BG = (5, 5, 7, 255)          # preto
NEON = (255, 42, 60)         # vermelho neon
CORE = (255, 214, 219)       # centro quase branco do brilho

# Letras em grade 5x7
G = ["01110", "10001", "10000", "10111", "10001", "10001", "01110"]
S = ["01111", "10000", "10000", "01110", "00001", "00001", "11110"]
GLYPHS = (G, S)
COLS = 11   # 5 + 1 espaço + 5
ROWS = 7


def _mask(size: int) -> list[list[float]]:
    """Máscara 0..1 do monograma GS centralizado, com margem."""
    margin = size * 0.14
    cell = (size - 2 * margin) / COLS
    top = (size - cell * ROWS) / 2
    mask = [[0.0] * size for _ in range(size)]
    for gi, glyph in enumerate(GLYPHS):
        for gy, row in enumerate(glyph):
            for gx, bit in enumerate(row):
                if bit != "1":
                    continue
                x0 = margin + (gi * 6 + gx) * cell
                y0 = top + gy * cell
                for y in range(size):
                    if y0 - 1 <= y < y0 + cell + 1:
                        for x in range(size):
                            if x0 - 1 <= x < x0 + cell + 1:
                                cov_x = min(x + 1, x0 + cell) - max(x, x0)
                                cov_y = min(y + 1, y0 + cell) - max(y, y0)
                                cov = max(0.0, cov_x) * max(0.0, cov_y)
                                mask[y][x] = max(mask[y][x], min(1.0, cov))
    return mask


def _blur(mask: list[list[float]], radius: int) -> list[list[float]]:
    size = len(mask)
    if radius <= 0:
        return [row[:] for row in mask]
    tmp = [[0.0] * size for _ in range(size)]
    for y in range(size):
        acc = 0.0
        for x in range(-radius, size + radius):
            if 0 <= x + radius < size:
                acc += mask[y][x + radius]
            if 0 <= x - radius - 1 < size:
                acc -= mask[y][x - radius - 1]
            if 0 <= x < size:
                tmp[y][x] = acc / (2 * radius + 1)
    out = [[0.0] * size for _ in range(size)]
    for x in range(size):
        acc = 0.0
        for y in range(-radius, size + radius):
            if 0 <= y + radius < size:
                acc += tmp[y + radius][x]
            if 0 <= y - radius - 1 < size:
                acc -= tmp[y - radius - 1][x]
            if 0 <= y < size:
                out[y][x] = acc / (2 * radius + 1)
    return out


def render(size: int) -> list[list[tuple[int, int, int, int]]]:
    """Pixels RGBA do ícone no tamanho pedido (fundo preto + GS neon)."""
    mask = _mask(size)
    glow = _blur(_blur(mask, max(1, size // 32)), max(1, size // 32))
    rows = []
    for y in range(size):
        row = []
        for x in range(size):
            m, g = mask[y][x], min(1.0, glow[y][x] * 2.2)
            r = BG[0] + (NEON[0] - BG[0]) * g
            gg = BG[1] + (NEON[1] - BG[1]) * g
            b = BG[2] + (NEON[2] - BG[2]) * g
            r += (CORE[0] - r) * m * 0.22
            gg += (CORE[1] - gg) * m * 0.22
            b += (CORE[2] - b) * m * 0.22
            row.append((int(r), int(gg), int(b), 255))
        rows.append(row)
    return rows


def _png(size: int) -> bytes:
    rows = render(size)
    raw = b"".join(b"\x00" + b"".join(bytes(px) for px in row) for row in rows)

    def chunk(tag: bytes, data: bytes) -> bytes:
        return (struct.pack(">I", len(data)) + tag + data
                + struct.pack(">I", zlib.crc32(tag + data) & 0xFFFFFFFF))

    ihdr = struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", ihdr)
            + chunk(b"IDAT", zlib.compress(raw, 9)) + chunk(b"IEND", b""))


def ico_bytes(sizes: tuple[int, ...] = SIZES) -> bytes:
    images = [(size, _png(size)) for size in sizes]
    header = struct.pack("<HHH", 0, 1, len(images))
    offset = len(header) + 16 * len(images)
    entries, blobs = b"", b""
    for size, img in images:
        entries += struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0,
                               1, 32, len(img), offset)
        blobs += img
        offset += len(img)
    return header + entries + blobs


if __name__ == "__main__":
    out = Path(__file__).with_name("gsboost.ico")
    out.write_bytes(ico_bytes())
    print(f"ícone gerado: {out} ({out.stat().st_size} bytes, "
          f"tamanhos {SIZES})")
