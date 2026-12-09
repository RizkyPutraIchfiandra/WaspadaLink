"""Bikin gambar OG/social preview tanpa dependensi runtime. Jalankan manual:

    python scripts/make_og.py

Hasil: app/static/assets/og.png (1200x630).
"""

from pathlib import Path

from PIL import Image, ImageDraw, ImageFont

W, H = 1200, 630
BASALT = (10, 15, 24)
LIMESTONE = (237, 230, 214)
MUTED = (164, 157, 140)
GOLD = (201, 162, 39)

FONT_DIR = Path("C:/Windows/Fonts")


def font(name: str, size: int) -> ImageFont.FreeTypeFont:
    try:
        return ImageFont.truetype(str(FONT_DIR / name), size)
    except OSError:
        return ImageFont.load_default(size)


def main() -> None:
    image = Image.new("RGB", (W, H), BASALT)
    draw = ImageDraw.Draw(image)

    # Cahaya hangat lembut dari atas, seperti lampu kuil.
    for radius in range(620, 0, -8):
        alpha = int(16 * (1 - radius / 620))
        draw.ellipse(
            (W // 2 - radius, -radius + 40, W // 2 + radius, radius + 40),
            fill=(BASALT[0] + alpha, BASALT[1] + alpha, BASALT[2] + alpha // 2),
        )

    # Frieze: deretan motif tipis, bukan garis penuh, supaya terasa diukir.
    def frieze(y: int) -> None:
        for i in range(14):
            x = 90 + i * 78
            draw.ellipse((x, y - 5, x + 10, y + 5), outline=GOLD, width=1)
            draw.line((x + 26, y - 7, x + 26, y + 7), fill=GOLD, width=1)
            draw.line((x + 38, y - 7, x + 46, y + 7), fill=GOLD, width=1)

    frieze(58)
    frieze(H - 58)

    # Ankh bergaris tipis sebagai penanda.
    cx, cy = 958, 268
    draw.ellipse((cx - 34, cy - 68, cx + 34, cy), outline=GOLD, width=2)
    draw.line((cx, cy, cx, cy + 124), fill=GOLD, width=2)
    draw.line((cx - 56, cy + 38, cx + 56, cy + 38), fill=GOLD, width=2)

    title = font("georgia.ttf", 88)
    subtitle = font("georgia.ttf", 40)
    label = font("consola.ttf", 22)

    draw.text((96, 210), "WaspadaLink", font=title, fill=LIMESTONE)
    draw.text((100, 320), "Periksa tautan", font=subtitle, fill=(210, 203, 188))
    draw.text((100, 372), "sebelum kau percaya.", font=subtitle, fill=(210, 203, 188))
    draw.text((100, 470), "HEURISTIK LINK SCAM · SETIAP SKOR DISERTAI ALASAN",
              font=label, fill=MUTED)

    out = Path(__file__).resolve().parent.parent / "app" / "static" / "assets" / "og.png"
    out.parent.mkdir(parents=True, exist_ok=True)
    image.save(out, "PNG", optimize=True)
    print(f"tersimpan: {out}")


if __name__ == "__main__":
    main()
