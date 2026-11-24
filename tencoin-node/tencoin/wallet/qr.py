"""
QR code matrix generation for payment-request display.

Uses the third-party `qrcode` package for the actual encoding (Reed-Solomon
error correction, version/mask selection) -- that part is genuinely
complex and not something to hand-roll. Only its pure-Python matrix output
is used (qrcode.QRCode.get_matrix()), which needs no image library (the
Pillow dependency `qrcode` normally pulls in is only for its *image*
factories, which this project never uses); the actual pixels are drawn by
the GUI itself with QPainter, so Pillow is not required.

New dependency: qrcode>=7.4 (see setup.py).
"""

from typing import List

import qrcode


def build_qr_matrix(data: str, box_border: int = 2) -> List[List[bool]]:
    """
    Returns a 2D list of booleans (True = dark module) for `data`, including
    the standard quiet-zone border (`box_border` modules on each side).
    """
    qr = qrcode.QRCode(
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=1,
        border=box_border,
    )
    qr.add_data(data)
    qr.make(fit=True)
    return qr.get_matrix()
