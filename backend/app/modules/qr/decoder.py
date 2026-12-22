"""Safe image validation and multi-strategy QR decoding via Pillow + OpenCV."""

from __future__ import annotations

import io

import cv2
import numpy as np
from PIL import Image, ImageOps, UnidentifiedImageError

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # 5 MB
MAX_IMAGE_PIXELS = 16_000_000  # 4000 x 4000 decompression-bomb guard
MAX_DIMENSION = 4096
ALLOWED_MIME_TYPES = frozenset({"image/png", "image/jpeg", "image/jpg"})
ALLOWED_FORMATS = frozenset({"PNG", "JPEG"})


class InvalidImageError(ValueError):
    """Raised when an uploaded file is not a valid/safe PNG or JPEG image."""


class ImageTooLargeError(ValueError):
    """Raised when an uploaded file exceeds byte or pixel limits."""


def _validate_and_load_rgb(data: bytes, content_type: str | None = None) -> np.ndarray:
    if not data:
        raise InvalidImageError("Uploaded file is empty.")
    if len(data) > MAX_UPLOAD_BYTES:
        raise ImageTooLargeError(f"Image exceeds the {MAX_UPLOAD_BYTES // (1024 * 1024)} MB upload limit.")

    if content_type:
        mime = content_type.split(";")[0].strip().lower()
        if mime and mime != "application/octet-stream" and mime not in ALLOWED_MIME_TYPES:
            raise InvalidImageError("Only PNG and JPEG images are supported.")

    prev_max = Image.MAX_IMAGE_PIXELS
    Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS
    try:
        with Image.open(io.BytesIO(data)) as probe:
            if probe.format not in ALLOWED_FORMATS:
                raise InvalidImageError("File content is not a valid PNG or JPEG image.")
            w, h = probe.size
            if w <= 0 or h <= 0:
                raise InvalidImageError("Image has invalid dimensions.")
            if w * h > MAX_IMAGE_PIXELS or max(w, h) > MAX_DIMENSION:
                raise ImageTooLargeError(
                    f"Image dimensions ({w}x{h}) exceed the {MAX_DIMENSION}px / {MAX_IMAGE_PIXELS // 1_000_000}MP limit."
                )

        with Image.open(io.BytesIO(data)) as img:
            img.load()
            img = ImageOps.exif_transpose(img).convert("RGB")
            return np.asarray(img, dtype=np.uint8)
    except (InvalidImageError, ImageTooLargeError):
        raise
    except Image.DecompressionBombError as exc:
        raise ImageTooLargeError("Image exceeds safe decompression pixel limits.") from exc
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError) as exc:
        raise InvalidImageError("Could not decode image: file may be corrupted or unsupported.") from exc
    finally:
        Image.MAX_IMAGE_PIXELS = prev_max


def _decode_variant(detector: cv2.QRCodeDetector, img: np.ndarray) -> list[str]:
    found: list[str] = []
    try:
        ok, decoded, _, _ = detector.detectAndDecodeMulti(img)
        if ok and decoded:
            for item in decoded:
                if isinstance(item, str) and item.strip():
                    found.append(item)
    except cv2.error:
        pass

    if not found:
        try:
            text, _, _ = detector.detectAndDecode(img)
            if isinstance(text, str) and text.strip():
                found.append(text)
        except cv2.error:
            pass
    return found


def decode_qr_image(data: bytes, content_type: str | None = None) -> list[str]:
    """Validate an image safely and return deduplicated decoded QR strings."""
    rgb = _validate_and_load_rgb(data, content_type)
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    gray = cv2.cvtColor(bgr, cv2.COLOR_BGR2GRAY)
    detector = cv2.QRCodeDetector()

    results: list[str] = []
    seen: set[str] = set()

    def _collect(candidates: list[str]) -> None:
        for text in candidates:
            if text not in seen:
                seen.add(text)
                results.append(text)

    # 1. Direct multi-QR pass on full color and grayscale
    _collect(_decode_variant(detector, bgr))
    if not results:
        _collect(_decode_variant(detector, gray))

    # 2. Upscale small screenshots / cropped QR images
    if not results and max(gray.shape[:2]) < 900:
        up = cv2.resize(gray, None, fx=2.0, fy=2.0, interpolation=cv2.INTER_CUBIC)
        _collect(_decode_variant(detector, up))

    # 3. Contrast enhancement + Otsu binarization for real-world camera photos
    if not results:
        clahe = cv2.createCLAHE(clipLimit=2.0, tileGridSize=(8, 8)).apply(gray)
        _collect(_decode_variant(detector, clahe))
        if not results:
            _, otsu = cv2.threshold(clahe, 0, 255, cv2.THRESH_BINARY + cv2.THRESH_OTSU)
            _collect(_decode_variant(detector, otsu))

    return results
