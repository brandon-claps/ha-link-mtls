"""QR codes as inline SVG, made in the add-on (no third-party service sees the link)."""

from __future__ import annotations

import io

import qrcode
import qrcode.image.svg


def svg(text: str) -> str:
    img = qrcode.make(
        text,
        image_factory=qrcode.image.svg.SvgPathImage,
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=8,
        border=2,
    )
    buf = io.BytesIO()
    img.save(buf)
    out = buf.getvalue().decode()
    return out[out.index("<svg"):]
