"""Decode limited, single-frame images and pipe pixels to Tesseract in memory."""

import io
import os
import re
import shutil
import subprocess
from pathlib import Path

from PIL import Image, ImageOps

from utils.validation import InputError

MAX_BYTES = 5 * 1024 * 1024
MAX_PIXELS = 12_000_000


def executable():
    default = Path(r"C:\Program Files\Tesseract-OCR\tesseract.exe")
    return (
        os.getenv("TESSERACT_CMD")
        or shutil.which("tesseract")
        or (str(default) if default.is_file() else None)
    )


def extract_image(data: bytes) -> str:
    if not 0 < len(data) <= MAX_BYTES:
        raise InputError("Choose a nonempty PNG or JPEG up to 5 MB.")
    try:
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as image:
            if image.width * image.height > MAX_PIXELS or getattr(
                image, "is_animated", False
            ):
                raise InputError("Use one still image of at most 12 megapixels.")
            image.verify()
        with Image.open(io.BytesIO(data), formats=["PNG", "JPEG"]) as image:
            image.load()
            gray = ImageOps.grayscale(ImageOps.exif_transpose(image))
            if gray.resize((1, 1)).getpixel((0, 0)) < 105:
                gray = ImageOps.invert(gray)
            buf = io.BytesIO()
            ImageOps.autocontrast(gray).save(buf, format="PNG")
    except InputError:
        raise
    except (
        OSError,
        SyntaxError,
        ValueError,
        Image.DecompressionBombError,
        EOFError,
        OverflowError,
    ):
        raise InputError(
            "This file is damaged or is not a supported PNG or JPEG."
        ) from None
    cmd = executable()
    if not cmd:
        raise InputError(
            "Tesseract is missing. Set TESSERACT_CMD as shown in the README."
        )
    lang = os.getenv("OCR_LANG", "eng")
    if not re.fullmatch(r"[a-z]{3}(?:\+[a-z]{3})*", lang):
        raise InputError("Check the OCR_LANG setting.")
    try:
        proc = subprocess.run(
            [cmd, "stdin", "stdout", "-l", lang, "--psm", "6"],
            input=buf.getvalue(),
            capture_output=True,
            timeout=20,
            check=True,
            creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
        )
    except (OSError, subprocess.SubprocessError):
        raise InputError(
            "OCR failed. Check Tesseract and its language packs, or try a smaller crop."
        ) from None
    text = proc.stdout.decode("utf-8", errors="replace").strip()
    if not text:
        raise InputError(
            "No text detected. Crop around the message or use a clearer screenshot."
        )
    return text
