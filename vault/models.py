from django.db import models, transaction

import uuid
from datetime import timedelta

from django.conf import settings
from django.core.exceptions import ValidationError
from django.utils import timezone
from django.utils.text import slugify


def get_trash_retention_days() -> int:
    raw = getattr(settings, 'VAULT_TRASH_RETENTION_DAYS', 30)
    try:
        return max(0, int(raw))
    except (TypeError, ValueError):
        return 30


def get_trash_cutoff(now=None):
    reference = timezone.now() if now is None else now
    return reference - timedelta(days=get_trash_retention_days())

class Visibility(models.TextChoices):
    PRIVATE = 'private', 'Private'
    SHARED = 'shared', 'Shared'


# Create your models here.
class Folder(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    name = models.CharField(max_length=120)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='vault_folders',
    )
    parent = models.ForeignKey(
        'self',
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='subfolders',
    )
    visibility = models.CharField(
        max_length=16,
        choices=Visibility.choices,
        default=Visibility.PRIVATE,
        db_index=True,
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['name']

    def clean(self):
        super().clean()
        if self.name:
            self.name = self.name.strip()

        if self.parent_id:
            if self.parent_id == self.id:
                raise ValidationError({'parent': 'A folder cannot be its own parent.'})

            ancestor = self.parent
            seen = {self.id}
            while ancestor is not None:
                if ancestor.id in seen:
                    raise ValidationError({'parent': 'Folder nesting cannot form a cycle.'})
                seen.add(ancestor.id)
                ancestor = ancestor.parent

            if self.parent.visibility != self.visibility:
                raise ValidationError(
                    {'parent': 'Parent folder must have the same visibility.'}
                )
            if (
                self.visibility == Visibility.PRIVATE
                and self.owner_id
                and self.parent.owner_id != self.owner_id
            ):
                raise ValidationError(
                    {'parent': 'Private folders can only be placed inside your own private folders.'}
                )

    def get_ancestors(self):
        """Return breadcrumb path from top-level folder down to self."""
        chain = []
        seen = set()
        current = self
        while current is not None and current.id not in seen:
            chain.append(current)
            seen.add(current.id)
            current = current.parent
        chain.reverse()
        return chain

    @transaction.atomic
    def delete_and_reparent(self):
        """Move direct subfolders and files up to this folder's parent before deleting."""
        self.subfolders.update(parent=self.parent)
        self.files.update(folder=self.parent)
        self.delete()

    def __str__(self):
        return f'{self.name} ({self.get_visibility_display()})'


class Tag(models.Model):
    name = models.CharField(max_length=50, unique=True)
    slug = models.SlugField(max_length=60, unique=True)

    class Meta:
        ordering = ['name']

    def clean(self):
        super().clean()
        self.name = self.name.strip().lower()
        if not slugify(self.name):
            raise ValidationError({'name': 'Tag must contain letters or numbers.'})

    def save(self, *args, **kwargs):
        self.name = self.name.strip().lower()
        if not self.slug:
            self.slug = slugify(self.name)
        super().save(*args, **kwargs)

    def __str__(self):
        return self.name


class VaultFile(models.Model):
    id = models.UUIDField(primary_key=True, default=uuid.uuid4, editable=False)
    owner = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.CASCADE,
        related_name='vault_files',
    )
    folder = models.ForeignKey(
        Folder,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='files',
    )
    tags = models.ManyToManyField(Tag, blank=True, related_name='files')
    original_name = models.CharField(max_length=255)
    description = models.TextField(blank=True)
    size_bytes = models.PositiveBigIntegerField(default=0)
    visibility = models.CharField(
        max_length=16,
        choices=Visibility.choices,
        default=Visibility.PRIVATE,
        db_index=True,
    )
    wrapped_dek = models.BinaryField()
    dek_nonce = models.BinaryField()
    key_version = models.PositiveSmallIntegerField(default=1)
    is_passphrase_locked = models.BooleanField(default=False, db_index=True)
    sha256 = models.CharField(max_length=64)
    trashed_at = models.DateTimeField(null=True, blank=True, db_index=True)
    trashed_by = models.ForeignKey(
        settings.AUTH_USER_MODEL,
        on_delete=models.SET_NULL,
        null=True,
        blank=True,
        related_name='trashed_vault_files',
    )
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ['-created_at']
        indexes = [
            models.Index(fields=['visibility', '-created_at']),
            models.Index(fields=['owner', '-created_at']),
        ]

    @property
    def is_private(self) -> bool:
        return self.visibility == Visibility.PRIVATE

    @property
    def is_shared(self) -> bool:
        return self.visibility == Visibility.SHARED

    @property
    def is_trashed(self) -> bool:
        return self.trashed_at is not None

    @property
    def purge_due_at(self):
        if self.trashed_at is None:
            return None
        return self.trashed_at + timedelta(days=get_trash_retention_days())

    @property
    def is_purge_due(self) -> bool:
        due_at = self.purge_due_at
        if due_at is None:
            return False
        return timezone.now() >= due_at

    def clean(self):
        super().clean()
        if self.folder_id:
            if self.folder.visibility != self.visibility:
                raise ValidationError(
                    {'folder': 'Folder visibility must match the file visibility.'}
                )
            if (
                self.visibility == Visibility.PRIVATE
                and self.owner_id
                and self.folder.owner_id != self.owner_id
            ):
                raise ValidationError(
                    {'folder': 'Private files can only be placed in your own private folders.'}
                )

    def __str__(self):
        return self.original_name