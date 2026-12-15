"""Gera assets/gabrielboost.ico (raio verde em fundo grafite) só com stdlib.

Uso: python assets/make_icon.py
O .ico é gerado na fábrica (CI) antes do PyInstaller, então não precisa
versionar o binário.
"""
import struct
from pathlib import Path

SIZE = 64
BG = (11, 15, 20, 255)       # grafite
FG = (34, 230, 168, 255)     # verde neon
# raio simples em grade 16x16 (X = pixel aceso), escalado x4
BOLT = [
    ".......XXXX.....",
    "......XXXX......",
    ".....XXXX.......",
    "....XXXX........",
    "...XXXXXXXXXX...",
    "..XXXXXXXXXX....",
    ".....XXXX.......",
    "....XXXX........",
    "...XXXX.........",
    "..XXXX..........",
    ".XXXX...........",
    ".XXX............",
]


def pixels():
    rows = []
    for y in range(SIZE):
        row = []
        for x in range(SIZE):
            gx, gy = x * 16 // SIZE, (y - 8) * 16 // SIZE
            on = 0 <= gy < len(BOLT) and gx < 16 and BOLT[gy][gx] == "X"
            row.append(FG if on else BG)
        rows.append(row)
    return rows


def ico_bytes():
    rows = pixels()
    # BMP/DIB 32bpp, bottom-up, BGRA + máscara AND zerada
    dib = struct.pack("<IiiHHIIiiII", 40, SIZE, SIZE * 2, 1, 32, 0,
                      SIZE * SIZE * 4, 0, 0, 0, 0)
    body = b"".join(bytes((b, g, r, a)) for row in reversed(rows)
                    for (r, g, b, a) in row)
    mask = b"\x00" * ((SIZE // 8) * SIZE)
    image = dib + body + mask
    header = struct.pack("<HHH", 0, 1, 1)
    entry = struct.pack("<BBBBHHII", SIZE, SIZE, 0, 0, 1, 32,
                        len(image), len(header) + 16)
    return header + entry + image


if __name__ == "__main__":
    out = Path(__file__).with_name("gabrielboost.ico")
    out.write_bytes(ico_bytes())
    print(f"ícone gerado: {out} ({out.stat().st_size} bytes)")
