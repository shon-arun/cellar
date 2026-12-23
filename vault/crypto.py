import hashlib
import os
import secrets
import struct
import uuid
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings

MAGIC = b'CLRV'
FORMAT_VERSION = 1
KEY_VERSION = 1
DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MiB
NONCE_SIZE = 12
DEK_SIZE = 32
GCM_TAG_SIZE = 16

HEADER_STRUCT = struct.Struct('>4sBI12s')
CHUNK_LEN_STRUCT = struct.Struct('>I')
CHUNK_AAD_STRUCT = struct.Struct('>4sB16sQBI')
DEK_AAD_PREFIX = b'CLRV-DEK-v1'


class VaultCryptoError(Exception):
    """Base error for vault cryptographic operations."""


class VaultIntegrityError(VaultCryptoError):
    """Raised when key unwrapping or ciphertext authentication fails."""


@dataclass(frozen=True)
class EncryptedBlobInfo:
    size_bytes: int
    sha256: str
    wrapped_dek: bytes
    dek_nonce: bytes
    key_version: int = KEY_VERSION


def _coerce_uuid(file_uuid) -> uuid.UUID:
    if isinstance(file_uuid, uuid.UUID):
        return file_uuid
    return uuid.UUID(str(file_uuid))


def _resolve_kek(kek: bytes | None) -> bytes:
    key = settings.VAULT_MASTER_KEY if kek is None else kek
    if not isinstance(key, (bytes, bytearray)) or len(key) != DEK_SIZE:
        raise VaultCryptoError('KEK must be exactly 32 bytes.')
    return bytes(key)


def _derive_chunk_nonce(base_nonce: bytes, chunk_index: int) -> bytes:
    counter = b'\x00\x00\x00\x00' + struct.pack('>Q', chunk_index)
    return bytes(a ^ b for a, b in zip(base_nonce, counter))


def _read_exact(stream, size: int) -> bytes:
    chunks = []
    remaining = size
    while remaining > 0:
        piece = stream.read(remaining)
        if not piece:
            break
        chunks.append(piece)
        remaining -= len(piece)
    return b''.join(chunks)


def _iter_fixed_chunks(source, chunk_size: int):
    """Yield exact `chunk_size` blocks (with a shorter final block) from a stream or UploadedFile."""
    if hasattr(source, 'chunks'):
        raw_iter = source.chunks()
    else:
        raw_iter = iter(lambda: source.read(chunk_size), b'')

    buf = bytearray()
    for piece in raw_iter:
        if not piece:
            continue
        buf.extend(piece)
        while len(buf) >= chunk_size:
            yield bytes(buf[:chunk_size])
            del buf[:chunk_size]

    if buf:
        yield bytes(buf)


def get_vault_path(file_uuid, *, vault_root: Path | None = None) -> Path:
    uid = _coerce_uuid(file_uuid)
    root = Path(settings.VAULT_ROOT if vault_root is None else vault_root)
    return root / f'{uid}.enc'


def delete_vault_file(file_uuid, *, vault_root: Path | None = None) -> None:
    get_vault_path(file_uuid, vault_root=vault_root).unlink(missing_ok=True)


def wrap_dek(dek: bytes, file_uuid, *, kek: bytes | None = None) -> tuple[bytes, bytes]:
    if len(dek) != DEK_SIZE:
        raise VaultCryptoError('DEK must be exactly 32 bytes.')
    uid = _coerce_uuid(file_uuid)
    nonce = os.urandom(NONCE_SIZE)
    aad = DEK_AAD_PREFIX + uid.bytes
    wrapped = AESGCM(_resolve_kek(kek)).encrypt(nonce, dek, aad)
    return wrapped, nonce


def unwrap_dek(
    wrapped_dek: bytes,
    dek_nonce: bytes,
    file_uuid,
    *,
    kek: bytes | None = None,
) -> bytes:
    uid = _coerce_uuid(file_uuid)
    if len(dek_nonce) != NONCE_SIZE:
        raise VaultIntegrityError('Invalid DEK nonce length.')
    aad = DEK_AAD_PREFIX + uid.bytes
    try:
        dek = AESGCM(_resolve_kek(kek)).decrypt(bytes(dek_nonce), bytes(wrapped_dek), aad)
    except InvalidTag as exc:
        raise VaultIntegrityError('Failed to unwrap file encryption key.') from exc
    if len(dek) != DEK_SIZE:
        raise VaultIntegrityError('Unwrapped DEK has invalid length.')
    return dek


def encrypt_stream_to_file(
    source,
    file_uuid,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
    kek: bytes | None = None,
    vault_root: Path | None = None,
) -> EncryptedBlobInfo:
    """Envelope-encrypt a stream to `<VAULT_ROOT>/<uuid>.enc` atomically."""
    if chunk_size <= 0:
        raise ValueError('chunk_size must be positive.')

    uid = _coerce_uuid(file_uuid)
    dek = os.urandom(DEK_SIZE)
    wrapped_dek, dek_nonce = wrap_dek(dek, uid, kek=kek)

    base_nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(dek)
    hasher = hashlib.sha256()
    total_size = 0

    dest_path = get_vault_path(uid, vault_root=vault_root)
    dest_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = dest_path.with_name(f'{dest_path.name}.{secrets.token_hex(6)}.tmp')

    def write_chunk(out, plaintext: bytes, chunk_index: int, is_final: int) -> None:
        nonce = _derive_chunk_nonce(base_nonce, chunk_index)
        aad = CHUNK_AAD_STRUCT.pack(
            MAGIC,
            FORMAT_VERSION,
            uid.bytes,
            chunk_index,
            is_final,
            chunk_size,
        )
        ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
        out.write(CHUNK_LEN_STRUCT.pack(len(ciphertext)))
        out.write(ciphertext)

    try:
        with open(tmp_path, 'wb') as out:
            out.write(HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, chunk_size, base_nonce))

            chunk_iter = _iter_fixed_chunks(source, chunk_size)
            current = next(chunk_iter, None)

            if current is None:
                write_chunk(out, b'', 0, 1)
            else:
                chunk_index = 0
                while True:
                    nxt = next(chunk_iter, None)
                    is_final = 1 if nxt is None else 0
                    hasher.update(current)
                    total_size += len(current)
                    write_chunk(out, current, chunk_index, is_final)
                    if is_final:
                        break
                    current = nxt
                    chunk_index += 1

        os.replace(tmp_path, dest_path)
    except BaseException:
        tmp_path.unlink(missing_ok=True)
        raise

    return EncryptedBlobInfo(
        size_bytes=total_size,
        sha256=hasher.hexdigest(),
        wrapped_dek=wrapped_dek,
        dek_nonce=dek_nonce,
        key_version=KEY_VERSION,
    )


class DecryptingFileReader:
    """Streaming AES-256-GCM reader compatible with Django's FileResponse."""

    def __init__(
        self,
        path: Path,
        file_uuid,
        wrapped_dek: bytes,
        dek_nonce: bytes,
        *,
        kek: bytes | None = None,
    ):
        self._file_uuid = _coerce_uuid(file_uuid)
        dek = unwrap_dek(wrapped_dek, dek_nonce, self._file_uuid, kek=kek)
        self._aesgcm = AESGCM(dek)
        self._fh = open(path, 'rb')
        self._buf = bytearray()
        self._chunk_index = 0
        self._eof = False
        self._closed = False

        try:
            header = _read_exact(self._fh, HEADER_STRUCT.size)
            if len(header) != HEADER_STRUCT.size:
                raise VaultIntegrityError('Truncated encrypted file header.')

            magic, version, chunk_size, base_nonce = HEADER_STRUCT.unpack(header)
            if magic != MAGIC:
                raise VaultIntegrityError('Unrecognized encrypted file format.')
            if version != FORMAT_VERSION:
                raise VaultIntegrityError(f'Unsupported vault format version: {version}.')
            if chunk_size <= 0:
                raise VaultIntegrityError('Invalid chunk size in header.')

            self._version = version
            self._chunk_size = chunk_size
            self._base_nonce = base_nonce

            self._next_len_bytes = _read_exact(self._fh, CHUNK_LEN_STRUCT.size)
            if len(self._next_len_bytes) != CHUNK_LEN_STRUCT.size:
                raise VaultIntegrityError('Encrypted file contains no chunks.')
        except BaseException:
            self._close_fh()
            raise

    def _close_fh(self) -> None:
        if self._fh is not None:
            self._fh.close()
            self._fh = None

    def _decrypt_next_chunk(self) -> None:
        ct_len = CHUNK_LEN_STRUCT.unpack(self._next_len_bytes)[0]
        if ct_len < GCM_TAG_SIZE or ct_len > self._chunk_size + GCM_TAG_SIZE:
            self._close_fh()
            raise VaultIntegrityError('Invalid encrypted chunk length.')

        ciphertext = _read_exact(self._fh, ct_len)
        if len(ciphertext) != ct_len:
            self._close_fh()
            raise VaultIntegrityError('Truncated encrypted chunk payload.')

        peek = _read_exact(self._fh, CHUNK_LEN_STRUCT.size)
        if len(peek) == 0:
            is_final = 1
        elif len(peek) == CHUNK_LEN_STRUCT.size:
            is_final = 0
        else:
            self._close_fh()
            raise VaultIntegrityError('Truncated or trailing data after chunk.')

        nonce = _derive_chunk_nonce(self._base_nonce, self._chunk_index)
        aad = CHUNK_AAD_STRUCT.pack(
            MAGIC,
            self._version,
            self._file_uuid.bytes,
            self._chunk_index,
            is_final,
            self._chunk_size,
        )

        try:
            plaintext = self._aesgcm.decrypt(nonce, ciphertext, aad)
        except InvalidTag as exc:
            self._close_fh()
            raise VaultIntegrityError('Encrypted chunk failed authentication.') from exc

        self._buf.extend(plaintext)
        self._chunk_index += 1
        self._next_len_bytes = peek

        if is_final:
            self._eof = True
            self._close_fh()

    def read(self, size: int = -1) -> bytes:
        if self._closed:
            raise ValueError('I/O operation on closed file.')
        if size == 0:
            return b''

        if size is None or size < 0:
            while not self._eof:
                self._decrypt_next_chunk()
            data = bytes(self._buf)
            self._buf.clear()
            return data

        while len(self._buf) < size and not self._eof:
            self._decrypt_next_chunk()

        data = bytes(self._buf[:size])
        del self._buf[:size]
        return data

    def readable(self) -> bool:
        return not self._closed

    def seekable(self) -> bool:
        return False

    def writable(self) -> bool:
        return False

    def close(self) -> None:
        self._close_fh()
        self._buf.clear()
        self._closed = True

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc_val, exc_tb):
        self.close()
        return False


def open_decrypted_stream(
    file_uuid,
    wrapped_dek: bytes,
    dek_nonce: bytes,
    *,
    kek: bytes | None = None,
    vault_root: Path | None = None,
) -> DecryptingFileReader:
    path = get_vault_path(file_uuid, vault_root=vault_root)
    return DecryptingFileReader(path, file_uuid, wrapped_dek, dek_nonce, kek=kek)