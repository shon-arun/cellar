from pathlib import Path

MAX_IMAGE_PREVIEW_BYTES = 25 * 1024 * 1024  # 25 MiB
PREVIEW_HEADER_READ_SIZE = 64

ALLOWED_IMAGE_EXTENSIONS = frozenset({
    '.png',
    '.jpg',
    '.jpeg',
    '.webp',
    '.gif',
    '.bmp',
    '.avif',
})

AVIF_BRANDS = frozenset({b'avif', b'avis'})


def has_previewable_image_extension(filename: str) -> bool:
    return Path(filename or '').suffix.lower() in ALLOWED_IMAGE_EXTENSIONS


def is_previewable_image(vault_file) -> bool:
    if not has_previewable_image_extension(vault_file.original_name):
        return False
    return 0 < vault_file.size_bytes <= MAX_IMAGE_PREVIEW_BYTES


def is_image_too_large_for_preview(vault_file) -> bool:
    if not has_previewable_image_extension(vault_file.original_name):
        return False
    return vault_file.size_bytes > MAX_IMAGE_PREVIEW_BYTES


def detect_raster_image_mime(header: bytes) -> str | None:
    """Identify safe raster image formats strictly from decrypted magic bytes."""
    if not header:
        return None

    if header.startswith(b'\x89PNG\r\n\x1a\n'):
        return 'image/png'

    if header.startswith(b'\xff\xd8\xff'):
        return 'image/jpeg'

    if header.startswith((b'GIF87a', b'GIF89a')):
        return 'image/gif'

    if len(header) >= 12 and header[:4] == b'RIFF' and header[8:12] == b'WEBP':
        return 'image/webp'

    if len(header) >= 14 and header[:2] == b'BM':
        return 'image/bmp'

    # ISO BMFF ftyp box for AVIF (offset 4 = "ftyp", major brand or compatible brand = avif/avis)
    if len(header) >= 12 and header[4:8] == b'ftyp':
        major_brand = header[8:12]
        if major_brand in AVIF_BRANDS:
            return 'image/avif'
        box_size = int.from_bytes(header[:4], 'big')
        if box_size >= 16:
            scan_end = min(len(header), box_size)
            for offset in range(16, scan_end - 3, 4):
                if header[offset : offset + 4] in AVIF_BRANDS:
                    return 'image/avif'

    return None


class PrefixedReader:
    """Re-emits peeked header bytes before streaming the rest of a non-seekable reader."""

    def __init__(self, prefix: bytes, stream):
        self._prefix = memoryview(prefix)
        self._offset = 0
        self._stream = stream
        self._closed = False

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError('I/O operation on closed file.')
        if size == 0:
            return b''

        remaining_prefix = len(self._prefix) - self._offset

        if size is None or size < 0:
            head = bytes(self._prefix[self._offset :]) if remaining_prefix else b''
            self._offset = len(self._prefix)
            return head + self._stream.read()

        if remaining_prefix >= size:
            chunk = bytes(self._prefix[self._offset : self._offset + size])
            self._offset += size
            return chunk

        if remaining_prefix > 0:
            head = bytes(self._prefix[self._offset :])
            self._offset = len(self._prefix)
            tail = self._stream.read(size - remaining_prefix)
            return head + tail

        return self._stream.read(size)

    def readable(self) -> bool:
        return not self._closed and self._stream.readable()

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return False

    def close(self) -> None:
        if not self._closed:
            self._closed = True
            self._prefix.release()
            self._stream.close()

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False