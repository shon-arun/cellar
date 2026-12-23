from django.test import TestCase

import hashlib
import io
import os
import tempfile
import uuid
from pathlib import Path

from django.test import SimpleTestCase

from vault.crypto import (
    CHUNK_LEN_STRUCT,
    HEADER_STRUCT,
    VaultIntegrityError,
    encrypt_stream_to_file,
    get_vault_path,
    open_decrypted_stream,
)


# Create your tests here.
class FakeUploadedFile:
    """Mimics Django UploadedFile.chunks() yielding uneven pieces."""

    def __init__(self, data: bytes, piece_size: int = 333):
        self._data = data
        self._piece_size = piece_size

    def chunks(self):
        for i in range(0, len(self._data), self._piece_size):
            yield self._data[i : i + self._piece_size]


class VaultCryptoTests(SimpleTestCase):
    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self._tmpdir.name)
        self.kek = os.urandom(32)

    def tearDown(self):
        self._tmpdir.cleanup()

    def _roundtrip(self, payload: bytes, *, chunk_size: int = 1024, read_sizes=None):
        file_uuid = uuid.uuid4()
        info = encrypt_stream_to_file(
            io.BytesIO(payload),
            file_uuid,
            chunk_size=chunk_size,
            kek=self.kek,
            vault_root=self.vault_root,
        )

        self.assertEqual(info.size_bytes, len(payload))
        self.assertEqual(info.sha256, hashlib.sha256(payload).hexdigest())

        with open_decrypted_stream(
            file_uuid,
            info.wrapped_dek,
            info.dek_nonce,
            kek=self.kek,
            vault_root=self.vault_root,
        ) as reader:
            if read_sizes is None:
                result = reader.read()
            else:
                parts = []
                idx = 0
                while True:
                    n = read_sizes[idx % len(read_sizes)]
                    piece = reader.read(n)
                    if not piece:
                        break
                    parts.append(piece)
                    idx += 1
                result = b''.join(parts)

        self.assertEqual(result, payload)
        return file_uuid, info

    def test_empty_file_roundtrip(self):
        self._roundtrip(b'')

    def test_exact_chunk_boundaries(self):
        self._roundtrip(os.urandom(1024), chunk_size=1024)
        self._roundtrip(os.urandom(2048), chunk_size=1024)

    def test_multi_chunk_arbitrary_read_sizes_and_uploaded_file_chunks(self):
        payload = os.urandom(4096 + 137)
        self._roundtrip(payload, chunk_size=1024, read_sizes=[1, 17, 513, 1500])

        file_uuid = uuid.uuid4()
        info = encrypt_stream_to_file(
            FakeUploadedFile(payload, piece_size=271),
            file_uuid,
            chunk_size=1024,
            kek=self.kek,
            vault_root=self.vault_root,
        )
        with open_decrypted_stream(
            file_uuid,
            info.wrapped_dek,
            info.dek_nonce,
            kek=self.kek,
            vault_root=self.vault_root,
        ) as reader:
            self.assertEqual(reader.read(), payload)

    def test_wrong_kek_or_uuid_fails(self):
        file_uuid, info = self._roundtrip(b'top secret', chunk_size=1024)

        with self.assertRaises(VaultIntegrityError):
            open_decrypted_stream(
                file_uuid,
                info.wrapped_dek,
                info.dek_nonce,
                kek=os.urandom(32),
                vault_root=self.vault_root,
            )

        with self.assertRaises(VaultIntegrityError):
            open_decrypted_stream(
                uuid.uuid4(),
                info.wrapped_dek,
                info.dek_nonce,
                kek=self.kek,
                vault_root=self.vault_root,
            )

    def test_tampered_ciphertext_fails(self):
        file_uuid, info = self._roundtrip(os.urandom(2500), chunk_size=1024)
        path = get_vault_path(file_uuid, vault_root=self.vault_root)
        raw = bytearray(path.read_bytes())
        raw[HEADER_STRUCT.size + 10] ^= 0xFF
        path.write_bytes(raw)

        with self.assertRaises(VaultIntegrityError):
            with open_decrypted_stream(
                file_uuid,
                info.wrapped_dek,
                info.dek_nonce,
                kek=self.kek,
                vault_root=self.vault_root,
            ) as reader:
                reader.read()

    def test_truncation_and_trailing_bytes_fail(self):
        file_uuid, info = self._roundtrip(os.urandom(2500), chunk_size=1024)
        path = get_vault_path(file_uuid, vault_root=self.vault_root)
        original = path.read_bytes()

        # Truncate cleanly right after chunk 0 (still syntactically valid, wrong is_final AAD)
        first_len = CHUNK_LEN_STRUCT.unpack_from(original, HEADER_STRUCT.size)[0]
        truncated = original[: HEADER_STRUCT.size + CHUNK_LEN_STRUCT.size + first_len]
        path.write_bytes(truncated)

        with self.assertRaises(VaultIntegrityError):
            with open_decrypted_stream(
                file_uuid,
                info.wrapped_dek,
                info.dek_nonce,
                kek=self.kek,
                vault_root=self.vault_root,
            ) as reader:
                reader.read()

        # Append trailing garbage after valid final chunk
        path.write_bytes(original + b'\x00\x00\x00\x10' + b'x' * 16)
        with self.assertRaises(VaultIntegrityError):
            with open_decrypted_stream(
                file_uuid,
                info.wrapped_dek,
                info.dek_nonce,
                kek=self.kek,
                vault_root=self.vault_root,
            ) as reader:
                reader.read()

    def test_chunk_reordering_fails(self):
        file_uuid, info = self._roundtrip(os.urandom(2048), chunk_size=1024)
        path = get_vault_path(file_uuid, vault_root=self.vault_root)
        raw = path.read_bytes()

        pos = HEADER_STRUCT.size
        len0 = CHUNK_LEN_STRUCT.unpack_from(raw, pos)[0]
        end0 = pos + CHUNK_LEN_STRUCT.size + len0
        chunk0 = raw[pos:end0]
        chunk1 = raw[end0:]

        path.write_bytes(raw[:pos] + chunk1 + chunk0)

        with self.assertRaises(VaultIntegrityError):
            with open_decrypted_stream(
                file_uuid,
                info.wrapped_dek,
                info.dek_nonce,
                kek=self.kek,
                vault_root=self.vault_root,
            ) as reader:
                reader.read()

    def test_failed_encryption_cleans_up_temp_file(self):
        class BrokenStream:
            def read(self, _n=-1):
                raise RuntimeError('simulated read failure')

        with self.assertRaises(RuntimeError):
            encrypt_stream_to_file(
                BrokenStream(),
                uuid.uuid4(),
                chunk_size=1024,
                kek=self.kek,
                vault_root=self.vault_root,
            )

        self.assertEqual(list(self.vault_root.iterdir()), [])
        