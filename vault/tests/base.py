import io
import os
import tempfile
import uuid
from pathlib import Path

from django.contrib.auth import get_user_model
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import TestCase, override_settings
from django.utils.text import slugify

from vault.crypto import encrypt_stream_to_file, get_vault_path
from vault.models import Tag, VaultFile, Visibility

User = get_user_model()


class VaultTestCase(TestCase):
    PASSWORD = 'test-password-123!'

    @classmethod
    def setUpTestData(cls):
        cls.alice = User.objects.create_user(
            username='alice',
            email='alice@example.com',
            password=cls.PASSWORD,
        )
        cls.bob = User.objects.create_user(
            username='bob',
            email='bob@example.com',
            password=cls.PASSWORD,
        )
        cls.staff_user = User.objects.create_user(
            username='staff_user',
            email='staff@example.com',
            password=cls.PASSWORD,
            is_staff=True,
        )
        cls.admin_user = User.objects.create_superuser(
            username='admin_user',
            email='admin@example.com',
            password=cls.PASSWORD,
        )

    def setUp(self):
        self._tmpdir = tempfile.TemporaryDirectory()
        self.vault_root = Path(self._tmpdir.name)
        self.kek = os.urandom(32)
        self._settings_override = override_settings(
            VAULT_ROOT=self.vault_root,
            VAULT_MASTER_KEY=self.kek,
            VAULT_TRASH_RETENTION_DAYS=30,
            VAULT_ARGON2_MEMORY_COST=1024,
            VAULT_ARGON2_ITERATIONS=1,
            VAULT_ARGON2_LANES=1,
        )
        self._settings_override.enable()
        self.addCleanup(self._tmpdir.cleanup)
        self.addCleanup(self._settings_override.disable)

    def make_uploaded_file(
        self,
        name: str = 'sample.txt',
        content: bytes = b'encrypted vault payload',
        content_type: str = 'text/plain',
    ) -> SimpleUploadedFile:
        return SimpleUploadedFile(name, content, content_type=content_type)

    def create_vault_file(
        self,
        owner,
        *,
        name: str = 'secret.txt',
        content: bytes = b'hello vault',
        visibility: str = Visibility.PRIVATE,
        folder=None,
        description: str = '',
        tags: list[str] | None = None,
        trashed_at=None,
        trashed_by=None,
        passphrase: str | None = None,
    ) -> VaultFile:
        file_uuid = uuid.uuid4()
        blob = encrypt_stream_to_file(
            io.BytesIO(content),
            file_uuid,
            passphrase=passphrase,
        )
        vault_file = VaultFile.objects.create(
            id=file_uuid,
            owner=owner,
            folder=folder,
            original_name=name,
            description=description,
            size_bytes=blob.size_bytes,
            visibility=visibility,
            wrapped_dek=blob.wrapped_dek,
            dek_nonce=blob.dek_nonce,
            key_version=blob.key_version,
            is_passphrase_locked=blob.is_passphrase_locked,
            sha256=blob.sha256,
            trashed_at=trashed_at,
            trashed_by=trashed_by,
        )
        if tags:
            tag_objs = []
            for raw in tags:
                clean = raw.strip().lower()
                tag, _ = Tag.objects.get_or_create(
                    slug=slugify(clean),
                    defaults={'name': clean},
                )
                tag_objs.append(tag)
            vault_file.tags.set(tag_objs)
        return vault_file

    def blob_path(self, file_id) -> Path:
        return get_vault_path(file_id, vault_root=self.vault_root)

    def read_file_response(self, response) -> bytes:
        try:
            return b''.join(response.streaming_content)
        finally:
            response.close()